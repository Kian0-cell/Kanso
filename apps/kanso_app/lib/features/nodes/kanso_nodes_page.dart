import 'dart:convert';
import 'dart:io' show File;

import 'package:file_picker/file_picker.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../design/kanso_design.dart';
import '../../state/kanso_models.dart';
import '../../state/kanso_providers.dart';

/// Nodes page (`节点`): search, real URL/YAML/URI/file import sheet, lossless
/// 3-tab editor (`基础 / 协议 / 安全与传输`), sparkline + latency badges.
class KansoNodesPage extends ConsumerStatefulWidget {
  const KansoNodesPage({super.key});

  @override
  ConsumerState<KansoNodesPage> createState() => _KansoNodesPageState();
}

class _KansoNodesPageState extends ConsumerState<KansoNodesPage> {
  String _protoFilter = 'all';
  String _sortBy = 'default';
  final GlobalKey _topAddKey = GlobalKey();
  final GlobalKey _emptyAddKey = GlobalKey();

  void _showImportMenu(GlobalKey anchorKey) {
    showKansoPopupMenu(
      context: context,
      anchorKey: anchorKey,
      actions: <KansoPopupAction>[
        KansoPopupAction(
          icon: Icons.cloud_download_outlined,
          label: '订阅链接',
          subtitle: '拉取 http / https 订阅',
          onTap: () => _openImportSheet(mode: 'url', anchorKey: anchorKey),
        ),
        KansoPopupAction(
          icon: Icons.upload_file_outlined,
          label: '本地文件',
          subtitle: 'YAML / YML / TXT',
          onTap: _pickFileDirectly,
        ),
        KansoPopupAction(
          icon: Icons.content_paste_outlined,
          label: '粘贴配置',
          subtitle: 'YAML / Base64 文本',
          onTap: () => _openImportSheet(mode: 'yaml', anchorKey: anchorKey),
        ),
        KansoPopupAction(
          icon: Icons.link_rounded,
          label: '单条节点',
          subtitle: 'VLESS / SS / Trojan / Hy2',
          dividerBefore: true,
          onTap: () => _openImportSheet(mode: 'uri', anchorKey: anchorKey),
        ),
        KansoPopupAction(
          icon: Icons.speed_rounded,
          label: '测速与排序',
          subtitle: '快速批量体检',
          dividerBefore: true,
          children: <KansoPopupAction>[
            KansoPopupAction(
              icon: Icons.network_ping_rounded,
              label: '全部测延迟',
              onTap: _testAllNodes,
            ),
            KansoPopupAction(
              icon: Icons.sort_rounded,
              label: '按延迟升序',
              selected: _sortBy == 'rtt',
              onTap: () => setState(() => _sortBy = 'rtt'),
            ),
            KansoPopupAction(
              icon: Icons.sort_by_alpha_rounded,
              label: '默认顺序',
              selected: _sortBy == 'default',
              onTap: () => setState(() => _sortBy = 'default'),
            ),
          ],
        ),
      ],
    );
  }

  Future<void> _pickFileDirectly() async {
    try {
      final result = await FilePicker.pickFiles(
        type: FileType.custom,
        allowedExtensions: const <String>['yaml', 'yml', 'txt', 'conf'],
      );
      if (result.isEmpty) return;
      final path = result.first.path;
      if (path == null || path.isEmpty) return;
      final content = await File(path).readAsString();
      final res = await ref
          .read(kansoAppProvider.notifier)
          .importSubscriptionText(content);
      if (!mounted) return;
      _showImportToast(res);
    } catch (e) {
      if (!mounted) return;
      KansoToast.show(
        context,
        message: '读取本地文件失败：$e',
        tone: KansoStatusKind.error,
      );
    }
  }

  void _showImportToast(
    ({
      String? error,
      int nodeCount,
      int groupCount,
      String format,
      List<String> warnings,
    }) result,
  ) {
    if (result.error != null) {
      KansoToast.show(
        context,
        message: result.error!,
        tone: KansoStatusKind.error,
        duration: const Duration(seconds: 4),
      );
    } else {
      final grpSuffix =
          result.groupCount > 0 ? ' · ${result.groupCount} 个分组' : '';
      KansoToast.show(
        context,
        message: '已导入 ${result.nodeCount} 个节点$grpSuffix（${result.format}）',
        tone: KansoStatusKind.good,
      );
    }
  }

  void _openImportSheet({String mode = 'url', GlobalKey? anchorKey}) {
    final title = switch (mode) {
      'url' => '从订阅链接导入',
      'uri' => '导入单条节点 URI',
      _ => '粘贴配置或 Base64 文本',
    };
    KansoInsetSheet.show<void>(
      context,
      title: title,
      anchorKey: anchorKey,
      child: _ImportSubscriptionSheet(
        onImported: (result) {
          if (!mounted) return;
          _showImportToast(result);
        },
      ),
    );
  }

  void _openNodeProbeSheet(
    KansoProxyNode node, {
    bool autoRunSpeed = false,
    bool autoRunLatency = false,
  }) {
    KansoInsetSheet.show<void>(
      context,
      title: '节点测速 · ${node.displayName}',
      child: _NodeProbeSheet(
        endpointHashHex: node.endpointHashHex,
        autoRunSpeed: autoRunSpeed,
        autoRunLatency: autoRunLatency,
        onEditNode: (latest) {
          Navigator.of(context).pop();
          _openNodeEditor(latest);
        },
      ),
    );
  }

  Future<void> _testAllNodes() async {
    final notifier = ref.read(kansoAppProvider.notifier);
    final count = ref.read(kansoAppProvider).nodes.length;
    if (count == 0) return;
    await notifier.probeAllNodes(measureSpeed: false);
    if (!mounted) return;
    final okCount = ref
        .read(kansoAppProvider)
        .nodes
        .where((n) => n.rttMs != null && !n.isError)
        .length;
    KansoToast.show(
      context,
      message: '测延迟完成：$okCount / $count 个节点可用',
      tone: okCount > 0 ? KansoStatusKind.good : KansoStatusKind.warn,
    );
  }

  void _openNodeEditor(KansoProxyNode node) {
    KansoInsetSheet.show<void>(
      context,
      title: '编辑节点 · ${node.displayName}',
      child: _EditableNodeSheet(
        node: node,
        isActive: ref.read(kansoAppProvider).activeNodeName == node.displayName,
        onTestSpeed: () {
          Navigator.of(context).pop();
          _openNodeProbeSheet(node, autoRunSpeed: true);
        },
        onSetActive: () async {
          await ref.read(kansoAppProvider.notifier).selectActiveNode(node);
          if (!mounted) return;
          Navigator.of(context).pop();
          KansoToast.show(
            context,
            message: '已设为当前出口：${node.displayName}',
            tone: KansoStatusKind.good,
          );
        },
        onSaved: (err) {
          if (!mounted) return;
          if (err == null) {
            Navigator.of(context).pop();
            KansoToast.show(
              context,
              message: '节点已校验并保存',
              tone: KansoStatusKind.good,
            );
          }
        },
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final state = ref.watch(kansoAppProvider);
    final filteredList = state.nodes
        .where((n) {
          return switch (_protoFilter) {
            'ok' => n.rttMs != null && !n.isError,
            'all' => true,
            _ => n.protocol.toLowerCase() == _protoFilter,
          };
        })
        .toList();
    if (_sortBy == 'rtt') {
      filteredList.sort((a, b) {
        final av = (a.isError || a.rttMs == null) ? 1 << 30 : a.rttMs!;
        final bv = (b.isError || b.rttMs == null) ? 1 << 30 : b.rttMs!;
        return av.compareTo(bv);
      });
    } else if (_sortBy == 'speed') {
      filteredList.sort((a, b) => (b.downBps ?? -1).compareTo(a.downBps ?? -1));
    }
    final filtered = filteredList;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Padding(
          padding: const EdgeInsets.fromLTRB(
            KansoSpacing.s24,
            KansoSpacing.s12,
            KansoSpacing.s24,
            KansoSpacing.s12,
          ),
          child: Row(
            children: <Widget>[
              Text(
                '节点',
                style: KansoTypography.titlePage(t.textPrimary)
                    .copyWith(fontSize: 22, fontWeight: FontWeight.w700),
              ),
              if (state.nodes.isNotEmpty) ...<Widget>[
                const SizedBox(width: KansoSpacing.s8),
                KansoRuleChip(label: '${state.nodes.length}'),
              ],
              const Spacer(),
              if (state.nodes.isNotEmpty) ...<Widget>[
                KansoActionButton(
                  label: state.testingNodeHashes.isNotEmpty
                      ? '测速中 (${state.testingNodeHashes.length})'
                      : '测延迟',
                  icon: Icons.network_ping_rounded,
                  loading: state.testingNodeHashes.isNotEmpty,
                  onPressed: state.testingNodeHashes.isNotEmpty
                      ? null
                      : _testAllNodes,
                ),
                const SizedBox(width: KansoSpacing.s8),
              ],
              KeyedSubtree(
                key: _topAddKey,
                child: KansoActionButton(
                  label: '添加配置',
                  icon: Icons.add_rounded,
                  primary: true,
                  onPressed: () => _showImportMenu(_topAddKey),
                ),
              ),
            ],
          ),
        ),
        if (state.nodes.length >= 2) ...<Widget>[
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: KansoSpacing.s24),
            child: Wrap(
              spacing: 6,
              runSpacing: 6,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: <Widget>[
                for (final item in const <(String, String)>[
                  ('all', '全部'),
                  ('ok', '可用'),
                  ('vless', 'VLESS'),
                  ('hysteria2', 'Hy2'),
                  ('shadowsocks', 'SS'),
                  ('trojan', 'Trojan'),
                ])
                  KansoFilterPill(
                    label: item.$2,
                    selected: _protoFilter == item.$1,
                    onTap: () => setState(() => _protoFilter = item.$1),
                  ),
                const SizedBox(width: 6),
                for (final sort in const <(String, String, IconData)>[
                  ('default', '默认', Icons.sort_rounded),
                  ('rtt', '延迟最低', Icons.bolt_rounded),
                  ('speed', '速率最高', Icons.south_rounded),
                ])
                  KansoFilterPill(
                    label: sort.$2,
                    icon: _sortBy == sort.$1 ? Icons.check_rounded : sort.$3,
                    selected: _sortBy == sort.$1,
                    onTap: () => setState(() => _sortBy = sort.$1),
                  ),
              ],
            ),
          ),
        ],
        const SizedBox(height: KansoSpacing.s12),
        Expanded(
          child: KansoTabTransition(
            childKey: ValueKey<String>(
              '$_protoFilter|$_sortBy|${filtered.isEmpty}',
            ),
            motionTier: state.settings.motionTier,
            child: filtered.isEmpty
                ? Center(
                  child: Padding(
                    padding: const EdgeInsets.all(KansoSpacing.s24),
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      children: <Widget>[
                        const KansoEmptyHaloIcon(
                          icon: Icons.layers_outlined,
                          size: 96,
                        ),
                        const SizedBox(height: KansoSpacing.s20),
                        Text(
                          '尚未载入订阅',
                          style: KansoTypography.titleSection(t.textPrimary)
                              .copyWith(fontSize: 19),
                        ),
                        const SizedBox(height: 6),
                        Text(
                          '引入订阅链接、本地配置文件或节点 URI 后即可在此管理。',
                          textAlign: TextAlign.center,
                          style: KansoTypography.bodySecondary(t.textSecondary),
                        ),
                        const SizedBox(height: KansoSpacing.s20),
                        KansoAnimatedPress(
                          child: FilledButton.icon(
                            key: _emptyAddKey,
                            style: FilledButton.styleFrom(
                              padding: const EdgeInsets.symmetric(
                                horizontal: 22,
                                vertical: 13,
                              ),
                              shape: RoundedRectangleBorder(
                                borderRadius:
                                    BorderRadius.circular(KansoRadii.pill),
                              ),
                            ),
                            onPressed: () => _showImportMenu(_emptyAddKey),
                            icon: const Icon(Icons.add_rounded, size: 18),
                            label: const Text('添加订阅'),
                          ),
                        ),
                      ],
                    ),
                  ),
                )
              : LayoutBuilder(
                  builder: (context, constraints) {
                    final availW = (constraints.maxWidth - KansoSpacing.s24 * 2)
                        .clamp(280.0, 4096.0);
                    final cols = availW >= 1060
                        ? 3
                        : (availW >= 660 ? 2 : 1);
                    const gap = 14.0;
                    final cardW = cols == 1
                        ? availW
                        : (availW - gap * (cols - 1)) / cols;
                    return SingleChildScrollView(
                      padding: const EdgeInsets.fromLTRB(
                        KansoSpacing.s24,
                        0,
                        KansoSpacing.s24,
                        104,
                      ),
                      child: Wrap(
                        spacing: gap,
                        runSpacing: gap,
                        children: <Widget>[
                          for (var index = 0;
                              index < filtered.length;
                              index++) ...<Widget>[
                            Builder(
                              builder: (context) {
                                final node = filtered[index];
                                final isActiveOutbound =
                                    state.activeNodeName == node.displayName;
                                final isTesting = state.testingNodeHashes
                                    .contains(node.endpointHashHex);
                                return SizedBox(
                                  width: cardW,
                                  child: KansoEntranceTransition(
                                    index: index,
                                    motionTier: state.settings.motionTier,
                                    child: KansoSolidCard(
                                      selected: isActiveOutbound,
                                      padding: const EdgeInsets.all(
                                        KansoSpacing.s16,
                                      ),
                                      onTap: () {
                                        KansoHaptics.light();
                                        _openNodeEditor(node);
                                      },
                                      child: Column(
                                        crossAxisAlignment:
                                            CrossAxisAlignment.start,
                                        children: <Widget>[
                                          Row(
                                            children: <Widget>[
                                              Container(
                                                width: 36,
                                                height: 36,
                                                alignment: Alignment.center,
                                                decoration: ShapeDecoration(
                                                  color: isActiveOutbound
                                                      ? t.accent
                                                      : t.surfaceSubtle,
                                                  shape:
                                                      KansoShapes.squircle(11),
                                                ),
                                                child: Text(
                                                  node.protocol.isEmpty
                                                      ? 'X'
                                                      : node.protocol[0]
                                                          .toUpperCase(),
                                                  style: KansoTypography
                                                      .titleSection(
                                                    isActiveOutbound
                                                        ? t.onAccent
                                                        : t.textSecondary,
                                                  ).copyWith(
                                                    fontSize: 15,
                                                    fontWeight: FontWeight.w700,
                                                  ),
                                                ),
                                              ),
                                              const SizedBox(width: 12),
                                              Expanded(
                                                child: Column(
                                                  crossAxisAlignment:
                                                      CrossAxisAlignment.start,
                                                  children: <Widget>[
                                                    Row(
                                                      children: <Widget>[
                                                        Flexible(
                                                          child: Text(
                                                            node.displayName,
                                                            maxLines: 1,
                                                            overflow:
                                                                TextOverflow
                                                                    .ellipsis,
                                                            style: KansoTypography
                                                                .bodyPrimary(
                                                              t.textPrimary,
                                                            ).copyWith(
                                                              fontSize: 14,
                                                              fontWeight:
                                                                  isActiveOutbound
                                                                      ? FontWeight
                                                                          .w700
                                                                      : FontWeight
                                                                          .w600,
                                                            ),
                                                          ),
                                                        ),
                                                        if (isActiveOutbound) ...<Widget>[
                                                          const SizedBox(
                                                            width: 6,
                                                          ),
                                                          KansoShimmerBadge(
                                                            label: '当前出口',
                                                            color: t.statusGood,
                                                            active: true,
                                                          ),
                                                        ],
                                                      ],
                                                    ),
                                                    const SizedBox(height: 3),
                                                    Text(
                                                      '${node.protocol.toUpperCase()} · ${node.security} · ${node.transport}',
                                                      maxLines: 1,
                                                      overflow:
                                                          TextOverflow.ellipsis,
                                                      style: KansoTypography
                                                          .codeMono(
                                                        t.textTertiary,
                                                      ).copyWith(fontSize: 11),
                                                    ),
                                                  ],
                                                ),
                                              ),
                                            ],
                                          ),
                                          if (node.encryption.isNotEmpty ||
                                              node.downBps != null ||
                                              node.skipsCertVerify) ...<Widget>[
                                            const SizedBox(height: 10),
                                            Wrap(
                                              spacing: 6,
                                              runSpacing: 4,
                                              children: <Widget>[
                                                if (node.downBps != null)
                                                  KansoRuleChip(
                                                    label:
                                                        '↓ ${formatKansoRate(node.downBps)}',
                                                    tone: KansoStatusKind.good,
                                                  ),
                                                if (node.encryption.isNotEmpty)
                                                  KansoRuleChip(
                                                    label: node.encryption,
                                                    tone:
                                                        KansoStatusKind.neutral,
                                                  ),
                                                if (node.skipsCertVerify)
                                                  KansoRuleChip(
                                                    label: state.settings
                                                            .enforceTlsCertVerify
                                                        ? '已强制校验证书'
                                                        : '⚠ 跳过证书校验',
                                                    tone: state.settings
                                                            .enforceTlsCertVerify
                                                        ? KansoStatusKind.good
                                                        : KansoStatusKind.warn,
                                                  ),
                                              ],
                                            ),
                                          ],
                                          const SizedBox(height: 12),
                                          Divider(
                                            height: 1,
                                            color: t.borderHairline,
                                          ),
                                          const SizedBox(height: 10),
                                          Row(
                                            children: <Widget>[
                                              Tooltip(
                                                message:
                                                    '点击查看测速详情 / 重测延迟',
                                                child: KansoAnimatedPress(
                                                  onTap: () {
                                                    _openNodeProbeSheet(
                                                      node,
                                                      autoRunLatency:
                                                          node.rttMs == null &&
                                                              !node.isError,
                                                    );
                                                  },
                                                  child: Row(
                                                    mainAxisSize:
                                                        MainAxisSize.min,
                                                    children: <Widget>[
                                                      KansoSparkline(
                                                        samples: node.sparkline,
                                                      ),
                                                      const SizedBox(width: 8),
                                                      if (isTesting)
                                                        const SizedBox(
                                                          width: 14,
                                                          height: 14,
                                                          child:
                                                              CircularProgressIndicator(
                                                            strokeWidth: 1.8,
                                                          ),
                                                        )
                                                      else
                                                        KansoLatencyBadge(
                                                          rttMs: node.rttMs,
                                                          isError: node.isError,
                                                        ),
                                                    ],
                                                  ),
                                                ),
                                              ),
                                              const Spacer(),
                                              if (!isActiveOutbound) ...<Widget>[
                                                KansoFilterPill(
                                                  label: '切换',
                                                  selected: false,
                                                  onTap: () async {
                                                    await ref
                                                        .read(
                                                          kansoAppProvider
                                                              .notifier,
                                                        )
                                                        .selectActiveNode(node);
                                                    if (!context.mounted) {
                                                      return;
                                                    }
                                                    KansoToast.show(
                                                      context,
                                                      message:
                                                          '已切换当前出口：${node.displayName}',
                                                      tone:
                                                          KansoStatusKind.good,
                                                    );
                                                  },
                                                ),
                                                const SizedBox(width: 6),
                                              ],
                                              KansoFilterPill(
                                                label: '测速',
                                                icon: Icons.speed_rounded,
                                                selected: false,
                                                onTap: () {
                                                  if (isTesting) return;
                                                  _openNodeProbeSheet(
                                                    node,
                                                    autoRunSpeed: true,
                                                  );
                                                },
                                              ),
                                            ],
                                          ),
                                        ],
                                      ),
                                    ),
                                  ),
                                );
                              },
                            ),
                          ],
                        ],
                      ),
                    );
                  },
                ),
          ),
        ),
      ],
    );
  }
}

class _EditableNodeSheet extends ConsumerStatefulWidget {
  const _EditableNodeSheet({
    required this.node,
    required this.isActive,
    required this.onTestSpeed,
    required this.onSetActive,
    required this.onSaved,
  });

  final KansoProxyNode node;
  final bool isActive;
  final VoidCallback onTestSpeed;
  final Future<void> Function() onSetActive;
  final void Function(String? err) onSaved;

  @override
  ConsumerState<_EditableNodeSheet> createState() => _EditableNodeSheetState();
}

class _EditableNodeSheetState extends ConsumerState<_EditableNodeSheet> {
  late Map<String, dynamic> _doc;
  late final TextEditingController _nameCtrl;
  late final TextEditingController _serverCtrl;
  late final TextEditingController _portCtrl;
  late final TextEditingController _encCtrl;
  late final TextEditingController _credCtrl;
  late final TextEditingController _flowCtrl;
  late final TextEditingController _sniCtrl;
  late final TextEditingController _fpCtrl;
  late final TextEditingController _pbkCtrl;
  late final TextEditingController _sidCtrl;
  late final TextEditingController _pathCtrl;
  late final TextEditingController _hostCtrl;
  late final TextEditingController _rawJsonCtrl;
  bool _skipVerify = false;
  bool _saving = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    try {
      final decoded = jsonDecode(widget.node.nodeJson);
      _doc = decoded is Map<String, dynamic>
          ? decoded
          : <String, dynamic>{};
    } catch (_) {
      _doc = <String, dynamic>{};
    }

    final spec = (_doc['spec'] as Map<String, dynamic>?) ?? <String, dynamic>{};
    final proto = (spec['protocol'] as Map<String, dynamic>?) ?? <String, dynamic>{};
    final sec = (spec['security'] as Map<String, dynamic>?) ?? <String, dynamic>{};
    final tr = (spec['transport'] as Map<String, dynamic>?) ?? <String, dynamic>{};

    _nameCtrl = TextEditingController(text: (_doc['name'] as String?) ?? widget.node.displayName);
    _serverCtrl = TextEditingController(text: (_doc['server'] as String?) ?? widget.node.server);
    _portCtrl = TextEditingController(text: '${_doc['port'] ?? widget.node.port}');

    _encCtrl = TextEditingController(
      text: (proto['encryption'] as String?) ??
          (proto['cipher'] as String?) ??
          (proto['security_cipher'] as String?) ??
          widget.node.encryption,
    );
    _credCtrl = TextEditingController(
      text: (proto['uuid'] as String?) ??
          (proto['password'] as String?) ??
          (proto['auth'] as String?) ??
          '',
    );
    _flowCtrl = TextEditingController(text: (proto['flow'] as String?) ?? '');
    _sniCtrl = TextEditingController(text: (sec['sni'] as String?) ?? '');
    _fpCtrl = TextEditingController(text: (sec['fingerprint'] as String?) ?? '');
    _pbkCtrl = TextEditingController(text: (sec['public_key'] as String?) ?? '');
    _sidCtrl = TextEditingController(text: (sec['short_id'] as String?) ?? '');
    _skipVerify = sec['skip_cert_verify'] == true;
    _pathCtrl = TextEditingController(text: (tr['path'] as String?) ?? '');
    _hostCtrl = TextEditingController(text: (tr['host'] as String?) ?? '');
    _rawJsonCtrl = TextEditingController(
      text: _doc.isEmpty
          ? widget.node.nodeJson
          : const JsonEncoder.withIndent('  ').convert(_doc),
    );
  }

  @override
  void dispose() {
    _nameCtrl.dispose();
    _serverCtrl.dispose();
    _portCtrl.dispose();
    _encCtrl.dispose();
    _credCtrl.dispose();
    _flowCtrl.dispose();
    _sniCtrl.dispose();
    _fpCtrl.dispose();
    _pbkCtrl.dispose();
    _sidCtrl.dispose();
    _pathCtrl.dispose();
    _hostCtrl.dispose();
    _rawJsonCtrl.dispose();
    super.dispose();
  }

  String _composeEditedJson() {
    if (_doc.isEmpty) return _rawJsonCtrl.text.trim();
    final next = jsonDecode(jsonEncode(_doc)) as Map<String, dynamic>;
    next['name'] = _nameCtrl.text.trim();
    next['server'] = _serverCtrl.text.trim();
    next['port'] = int.tryParse(_portCtrl.text.trim()) ?? widget.node.port;

    final spec = (next['spec'] as Map<String, dynamic>?) ?? <String, dynamic>{};
    final proto = (spec['protocol'] as Map<String, dynamic>?) ?? <String, dynamic>{};
    final pType = proto['type'] as String?;
    if (pType == 'vless') {
      proto['encryption'] = _encCtrl.text.trim().isEmpty ? 'none' : _encCtrl.text.trim();
      if (_credCtrl.text.trim().isNotEmpty) proto['uuid'] = _credCtrl.text.trim();
      proto['flow'] = _flowCtrl.text.trim().isEmpty ? null : _flowCtrl.text.trim();
    } else if (pType == 'shadowsocks') {
      if (_encCtrl.text.trim().isNotEmpty) proto['cipher'] = _encCtrl.text.trim();
      if (_credCtrl.text.trim().isNotEmpty) proto['password'] = _credCtrl.text.trim();
    } else if (pType == 'vmess') {
      if (_encCtrl.text.trim().isNotEmpty) {
        proto['security_cipher'] = _encCtrl.text.trim();
      }
      if (_credCtrl.text.trim().isNotEmpty) proto['uuid'] = _credCtrl.text.trim();
    } else if (pType == 'trojan' || pType == 'any-tls') {
      if (_credCtrl.text.trim().isNotEmpty) proto['password'] = _credCtrl.text.trim();
    } else if (pType == 'hysteria2') {
      if (_credCtrl.text.trim().isNotEmpty) proto['auth'] = _credCtrl.text.trim();
    }

    final sec = (spec['security'] as Map<String, dynamic>?) ?? <String, dynamic>{};
    final sType = sec['type'] as String?;
    if (sType == 'tls') {
      sec['sni'] = _sniCtrl.text.trim().isEmpty ? null : _sniCtrl.text.trim();
      sec['fingerprint'] = _fpCtrl.text.trim().isEmpty ? null : _fpCtrl.text.trim();
      sec['skip_cert_verify'] = _skipVerify;
    } else if (sType == 'reality') {
      sec['sni'] = _sniCtrl.text.trim();
      sec['fingerprint'] = _fpCtrl.text.trim().isEmpty ? null : _fpCtrl.text.trim();
      sec['public_key'] = _pbkCtrl.text.trim();
      sec['short_id'] = _sidCtrl.text.trim();
    }

    final tr = (spec['transport'] as Map<String, dynamic>?) ?? <String, dynamic>{};
    final tType = tr['type'] as String?;
    if (tType == 'web-socket' || tType == 'http-upgrade' || tType == 'x-http') {
      if (_pathCtrl.text.trim().isNotEmpty) tr['path'] = _pathCtrl.text.trim();
      if (tType != 'web-socket') {
        tr['host'] = _hostCtrl.text.trim().isEmpty ? null : _hostCtrl.text.trim();
      }
    }

    spec['protocol'] = proto;
    spec['security'] = sec;
    spec['transport'] = tr;
    next['spec'] = spec;
    return jsonEncode(next);
  }

  Future<void> _save({required bool useRawJson}) async {
    setState(() {
      _saving = true;
      _error = null;
    });
    final payload = useRawJson ? _rawJsonCtrl.text.trim() : _composeEditedJson();
    final err = await ref
        .read(kansoAppProvider.notifier)
        .updateNodeJson(widget.node.endpointHashHex, payload);
    if (!mounted) return;
    if (err != null) {
      setState(() {
        _saving = false;
        _error = err;
      });
      widget.onSaved(err);
      return;
    }
    widget.onSaved(null);
  }

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    return DefaultTabController(
      length: 4,
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          const TabBar(
            tabs: <Tab>[
              Tab(text: '基础'),
              Tab(text: '协议与加密'),
              Tab(text: '安全与传输'),
              Tab(text: 'JSON'),
            ],
          ),
          const SizedBox(height: KansoSpacing.s12),
          SizedBox(
            height: 290,
            child: TabBarView(
              children: <Widget>[
                SingleChildScrollView(
                  child: Column(
                    children: <Widget>[
                      _field(_nameCtrl, '节点名称'),
                      _field(_serverCtrl, '服务器地址'),
                      _field(_portCtrl, '端口', numeric: true),
                      const SizedBox(height: 6),
                      Row(
                        children: <Widget>[
                          KansoRuleChip(label: '协议 ${widget.node.protocol}'),
                          const SizedBox(width: 6),
                          KansoRuleChip(label: '安全 ${widget.node.security}'),
                          const SizedBox(width: 6),
                          KansoRuleChip(label: '传输 ${widget.node.transport}'),
                        ],
                      ),
                    ],
                  ),
                ),
                SingleChildScrollView(
                  child: Column(
                    children: <Widget>[
                      _field(_encCtrl, '加密方式 (encryption / cipher)'),
                      _field(_credCtrl, 'UUID / 密码'),
                      _field(_flowCtrl, '流控 (flow，如 xtls-rprx-vision)'),
                      const SizedBox(height: 6),
                      Text(
                        '提示：默认严格使用节点本身声明的加密与安全参数，不会擅自降级为明文。',
                        style: KansoTypography.bodySecondary(t.textTertiary)
                            .copyWith(fontSize: 12),
                      ),
                    ],
                  ),
                ),
                SingleChildScrollView(
                  child: Column(
                    children: <Widget>[
                      _field(_sniCtrl, 'SNI / ServerName'),
                      _field(_fpCtrl, '指纹 (chrome / safari / firefox)'),
                      if (widget.node.security == 'reality') ...<Widget>[
                        _field(_pbkCtrl, 'REALITY 公钥 (public_key)'),
                        _field(_sidCtrl, 'REALITY Short ID'),
                      ],
                      if (widget.node.security == 'tls')
                        SwitchListTile(
                          dense: true,
                          contentPadding: EdgeInsets.zero,
                          title: const Text('跳过证书验证'),
                          value: _skipVerify,
                          onChanged: (v) => setState(() => _skipVerify = v),
                        ),
                      _field(_pathCtrl, '传输路径 (path，如 /ws)'),
                      _field(_hostCtrl, 'Host 头（可选）'),
                    ],
                  ),
                ),
                Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: <Widget>[
                    Expanded(
                      child: TextField(
                        controller: _rawJsonCtrl,
                        expands: true,
                        maxLines: null,
                        textAlignVertical: TextAlignVertical.top,
                        style: KansoTypography.codeMono(t.textPrimary)
                            .copyWith(fontSize: 12),
                        decoration: const InputDecoration(
                          border: OutlineInputBorder(),
                          hintText: 'XoProxyNodeIR JSON',
                        ),
                      ),
                    ),
                    const SizedBox(height: 8),
                    OutlinedButton(
                      onPressed: _saving ? null : () => _save(useRawJson: true),
                      child: const Text('校验并保存原始 JSON'),
                    ),
                  ],
                ),
              ],
            ),
          ),
          if (_error != null) ...<Widget>[
            const SizedBox(height: KansoSpacing.s8),
            KansoInlineBanner(
              message: _error!,
              tone: KansoStatusKind.error,
              onDismiss: () => setState(() => _error = null),
            ),
          ],
          const SizedBox(height: KansoSpacing.s12),
          Row(
            children: <Widget>[
              if (!widget.isActive)
                OutlinedButton(
                  onPressed: _saving ? null : widget.onSetActive,
                  child: const Text('设为当前出口'),
                )
              else
                const KansoRuleChip(
                  label: '当前出口',
                  tone: KansoStatusKind.good,
                ),
              const SizedBox(width: KansoSpacing.s8),
              OutlinedButton.icon(
                onPressed: _saving ? null : widget.onTestSpeed,
                icon: const Icon(Icons.speed_rounded, size: 16),
                label: const Text('测速'),
              ),
              const Spacer(),
              FilledButton(
                onPressed: _saving ? null : () => _save(useRawJson: false),
                child: _saving
                    ? const SizedBox(
                        width: 16,
                        height: 16,
                        child: CircularProgressIndicator(strokeWidth: 2),
                      )
                    : const Text('校验并保存'),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _field(
    TextEditingController ctrl,
    String label, {
    bool numeric = false,
  }) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 10),
      child: TextField(
        controller: ctrl,
        keyboardType: numeric ? TextInputType.number : TextInputType.text,
        decoration: InputDecoration(
          labelText: label,
          isDense: true,
          border: const OutlineInputBorder(),
        ),
      ),
    );
  }
}

class _ImportSubscriptionSheet extends ConsumerStatefulWidget {
  const _ImportSubscriptionSheet({required this.onImported});

  final void Function(
    ({
      String? error,
      int nodeCount,
      int groupCount,
      String format,
      List<String> warnings,
    }) result,
  ) onImported;

  @override
  ConsumerState<_ImportSubscriptionSheet> createState() =>
      _ImportSubscriptionSheetState();
}

class _ImportSubscriptionSheetState
    extends ConsumerState<_ImportSubscriptionSheet> {
  final _controller = TextEditingController();
  bool _loading = false;
  String? _inlineError;

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  Future<void> _submitRaw(String raw) async {
    final trimmed = raw.trim();
    if (trimmed.isEmpty) {
      setState(() => _inlineError = '请先输入订阅链接、YAML 或节点 URI');
      return;
    }
    setState(() {
      _loading = true;
      _inlineError = null;
    });
    final res = await ref
        .read(kansoAppProvider.notifier)
        .importSubscriptionText(trimmed);
    if (!mounted) return;
    if (res.error != null) {
      setState(() {
        _loading = false;
        _inlineError = res.error;
      });
      widget.onImported(res);
      return;
    }
    Navigator.of(context).pop();
    widget.onImported(res);
  }

  Future<void> _pickFile() async {
    try {
      final result = await FilePicker.pickFiles(
        type: FileType.custom,
        allowedExtensions: const <String>['yaml', 'yml', 'txt', 'conf'],
      );
      if (result.isEmpty) return;
      final path = result.first.path;
      if (path == null || path.isEmpty) return;
      final content = await File(path).readAsString();
      _controller.text = content;
      await _submitRaw(content);
    } catch (e) {
      if (!mounted) return;
      setState(() => _inlineError = '读取本地文件失败：$e');
    }
  }

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      mainAxisSize: MainAxisSize.min,
      children: <Widget>[
        Text(
          '支持订阅链接（http/https）、Clash/Mihomo YAML、Base64 或多行节点 URI（VLESS / SS / Trojan / Hy2 / VMess / TUIC / AnyTLS）。',
          style: KansoTypography.bodySecondary(t.textSecondary),
        ),
        const SizedBox(height: KansoSpacing.s12),
        TextField(
          controller: _controller,
          maxLines: 6,
          enabled: !_loading,
          decoration: const InputDecoration(
            hintText: '粘贴 https://... 订阅链接，或直接粘贴 YAML / URI 内容...',
            border: OutlineInputBorder(),
          ),
        ),
        if (_inlineError != null) ...<Widget>[
          const SizedBox(height: KansoSpacing.s8),
          KansoInlineBanner(
            message: _inlineError!,
            tone: KansoStatusKind.error,
            onDismiss: () => setState(() => _inlineError = null),
          ),
        ],
        const SizedBox(height: KansoSpacing.s12),
        Row(
          children: <Widget>[
            OutlinedButton.icon(
              onPressed: _loading ? null : _pickFile,
              icon: const Icon(Icons.folder_open_rounded, size: 17),
              label: const Text('选择文件'),
            ),
            const SizedBox(width: KansoSpacing.s12),
            Expanded(
              child: FilledButton(
                onPressed: _loading ? null : () => _submitRaw(_controller.text),
                child: _loading
                    ? const SizedBox(
                        width: 16,
                        height: 16,
                        child: CircularProgressIndicator(strokeWidth: 2),
                      )
                    : const Text('解析并导入'),
              ),
            ),
          ],
        ),
      ],
    );
  }
}

class _NodeProbeSheet extends ConsumerStatefulWidget {
  const _NodeProbeSheet({
    required this.endpointHashHex,
    required this.autoRunSpeed,
    required this.autoRunLatency,
    required this.onEditNode,
  });

  final String endpointHashHex;
  final bool autoRunSpeed;
  final bool autoRunLatency;
  final void Function(KansoProxyNode node) onEditNode;

  @override
  ConsumerState<_NodeProbeSheet> createState() => _NodeProbeSheetState();
}

class _NodeProbeSheetState extends ConsumerState<_NodeProbeSheet> {
  @override
  void initState() {
    super.initState();
    if (widget.autoRunSpeed || widget.autoRunLatency) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (!mounted) return;
        _runProbe(measureSpeed: widget.autoRunSpeed);
      });
    }
  }

  KansoProxyNode? _findNode(KansoAppState state) {
    for (final n in state.nodes) {
      if (n.endpointHashHex == widget.endpointHashHex) return n;
    }
    return null;
  }

  Future<void> _runProbe({required bool measureSpeed}) async {
    final node = _findNode(ref.read(kansoAppProvider));
    if (node == null) return;
    await ref
        .read(kansoAppProvider.notifier)
        .probeNode(node, measureSpeed: measureSpeed);
  }

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final state = ref.watch(kansoAppProvider);
    final node = _findNode(state);
    if (node == null) {
      return Text(
        '节点已移除',
        style: KansoTypography.bodySecondary(t.textSecondary),
      );
    }
    final isTesting = state.testingNodeHashes.contains(node.endpointHashHex);
    final hasResult =
        node.lastTestedAt != null || node.rttMs != null || node.isError;

    final statusLabel = isTesting
        ? '正在测试...'
        : (!hasResult ? '未测试' : (node.isError ? '不可用' : '可用'));
    final statusTone = isTesting
        ? KansoStatusKind.neutral
        : (!hasResult
            ? KansoStatusKind.neutral
            : (node.isError ? KansoStatusKind.error : KansoStatusKind.good));

    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Row(
          children: <Widget>[
            KansoRuleChip(label: statusLabel, tone: statusTone),
            if (node.httpStatus != null) ...<Widget>[
              const SizedBox(width: 6),
              KansoRuleChip(label: 'HTTP ${node.httpStatus}'),
            ],
            const Spacer(),
            if (isTesting)
              const SizedBox(
                width: 16,
                height: 16,
                child: CircularProgressIndicator(strokeWidth: 2),
              ),
          ],
        ),
        const SizedBox(height: KansoSpacing.s12),
        Wrap(
          spacing: 6,
          runSpacing: 4,
          children: <Widget>[
            KansoRuleChip(label: node.protocol),
            if (node.encryption.isNotEmpty)
              KansoRuleChip(
                label: node.encryption,
                tone: KansoStatusKind.neutral,
              ),
            KansoRuleChip(label: node.security),
            KansoRuleChip(label: node.transport),
          ],
        ),
        const SizedBox(height: KansoSpacing.s16),
        Row(
          children: <Widget>[
            Expanded(
              child: _probeMetricTile(
                context,
                label: '端到端延迟',
                value: node.rttMs != null ? '${node.rttMs} ms' : '—',
                sub: 'google.com/generate_204',
              ),
            ),
            const SizedBox(width: KansoSpacing.s8),
            Expanded(
              child: _probeMetricTile(
                context,
                label: '握手耗时',
                value: node.handshakeMs != null ? '${node.handshakeMs} ms' : '—',
                sub: '协议 / 加密 / 传输',
              ),
            ),
          ],
        ),
        const SizedBox(height: KansoSpacing.s8),
        _probeMetricTile(
          context,
          label: '下载速率',
          value: node.downBps != null ? formatKansoRate(node.downBps) : '—',
          sub: node.speedBytes > 0
              ? '实测采样 ${formatKansoBytes(node.speedBytes)}（speed.cloudflare.com）'
              : '点击「下载测速」发起 4 路并发 10s 持续流采样（无限速）',
        ),
        if (node.sparkline.isNotEmpty) ...<Widget>[
          const SizedBox(height: KansoSpacing.s12),
          Container(
            padding: const EdgeInsets.all(KansoSpacing.s12),
            decoration: BoxDecoration(
              color: t.surfaceSubtle,
              borderRadius: BorderRadius.circular(KansoRadii.control),
            ),
            child: Row(
              children: <Widget>[
                Text(
                  '历史延迟 (${node.sparkline.length})',
                  style: KansoTypography.bodySecondary(t.textSecondary)
                      .copyWith(fontSize: 12),
                ),
                const Spacer(),
                KansoSparkline(samples: node.sparkline),
              ],
            ),
          ),
        ],
        if (node.probeError != null && node.probeError!.isNotEmpty) ...<Widget>[
          const SizedBox(height: KansoSpacing.s12),
          KansoInlineBanner(
            message: node.probeError!,
            tone: KansoStatusKind.error,
          ),
        ],
        if (node.speedError != null && node.speedError!.isNotEmpty) ...<Widget>[
          const SizedBox(height: KansoSpacing.s8),
          KansoInlineBanner(
            message: '下载测速：${node.speedError!}',
            tone: KansoStatusKind.warn,
          ),
        ],
        const SizedBox(height: KansoSpacing.s16),
        Row(
          children: <Widget>[
            OutlinedButton.icon(
              onPressed: isTesting ? null : () => widget.onEditNode(node),
              icon: const Icon(Icons.edit_outlined, size: 16),
              label: const Text('编辑'),
            ),
            const Spacer(),
            OutlinedButton.icon(
              onPressed: isTesting ? null : () => _runProbe(measureSpeed: false),
              icon: const Icon(Icons.network_ping_rounded, size: 16),
              label: const Text('测延迟'),
            ),
            const SizedBox(width: KansoSpacing.s8),
            FilledButton.icon(
              onPressed: isTesting ? null : () => _runProbe(measureSpeed: true),
              icon: const Icon(Icons.speed_rounded, size: 16),
              label: const Text('下载测速'),
            ),
          ],
        ),
      ],
    );
  }

  Widget _probeMetricTile(
    BuildContext context, {
    required String label,
    required String value,
    required String sub,
  }) {
    final t = context.kanso;
    return Container(
      padding: const EdgeInsets.all(KansoSpacing.s12),
      decoration: BoxDecoration(
        color: t.surfaceSubtle,
        borderRadius: BorderRadius.circular(KansoRadii.control),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Text(
            label,
            style: KansoTypography.bodySecondary(t.textSecondary)
                .copyWith(fontSize: 12),
          ),
          const SizedBox(height: 4),
          Text(
            value,
            style: KansoTypography.titleSection(t.textPrimary).copyWith(
              fontFeatures: const <FontFeature>[FontFeature.tabularFigures()],
            ),
          ),
          const SizedBox(height: 2),
          Text(
            sub,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: KansoTypography.bodySecondary(t.textTertiary)
                .copyWith(fontSize: 11),
          ),
        ],
      ),
    );
  }
}

