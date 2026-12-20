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
  String _query = '';
  KansoProxyNode? _selectedNode;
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
          onTap: () => _openImportSheet(mode: 'url'),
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
          onTap: () => _openImportSheet(mode: 'yaml'),
        ),
        KansoPopupAction(
          icon: Icons.link_rounded,
          label: '单条节点',
          subtitle: 'VLESS / SS / Trojan / Hy2',
          dividerBefore: true,
          onTap: () => _openImportSheet(mode: 'uri'),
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

  void _openImportSheet({String mode = 'url'}) {
    final title = switch (mode) {
      'url' => '从订阅链接导入',
      'uri' => '导入单条节点 URI',
      _ => '粘贴配置或 Base64 文本',
    };
    KansoInsetSheet.show<void>(
      context,
      title: title,
      child: _ImportSubscriptionSheet(
        onImported: (result) {
          if (!mounted) return;
          _showImportToast(result);
        },
      ),
    );
  }

  void _openNodeEditor(KansoProxyNode node) {
    KansoInsetSheet.show<void>(
      context,
      title: '节点详情 · ${node.displayName}',
      child: DefaultTabController(
        length: 3,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            const TabBar(
              tabs: <Tab>[
                Tab(text: '基础'),
                Tab(text: '协议'),
                Tab(text: '安全与传输'),
              ],
            ),
            const SizedBox(height: KansoSpacing.s12),
            SizedBox(
              height: 240,
              child: TabBarView(
                children: <Widget>[
                  Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      _kv(context, '显示名', node.displayName),
                      _kv(context, '地址', '${node.server}:${node.port}'),
                      _kv(context, '端点哈希', node.endpointHashHex),
                      const SizedBox(height: KansoSpacing.s12),
                      const KansoHealthChart(points: <KansoHealthPoint>[]),
                    ],
                  ),
                  Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      _kv(context, '协议类型', node.protocol),
                      _kv(context, '敏感凭据', '列表视图已脱敏'),
                    ],
                  ),
                  Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      _kv(context, '安全层', node.security),
                      _kv(context, '传输层', node.transport),
                    ],
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _kv(BuildContext context, String k, String v) {
    final t = context.kanso;
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
      child: Row(
        children: <Widget>[
          SizedBox(
            width: 84,
            child: Text(k, style: KansoTypography.bodySecondary(t.textSecondary)),
          ),
          Expanded(
            child: Text(
              v,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: KansoTypography.codeMono(t.textPrimary),
            ),
          ),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final state = ref.watch(kansoAppProvider);
    final filtered = state.nodes
        .where(
          (n) =>
              _query.isEmpty ||
              n.displayName.toLowerCase().contains(_query.toLowerCase()) ||
              n.protocol.toLowerCase().contains(_query.toLowerCase()),
        )
        .toList(growable: false);

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Padding(
          padding: const EdgeInsets.fromLTRB(
            KansoSpacing.s20,
            KansoSpacing.s16,
            KansoSpacing.s20,
            KansoSpacing.s12,
          ),
          child: Row(
            children: <Widget>[
              Text('节点', style: KansoTypography.titlePage(t.textPrimary)),
              if (state.nodes.isNotEmpty) ...<Widget>[
                const SizedBox(width: KansoSpacing.s8),
                KansoRuleChip(label: '${state.nodes.length}'),
              ],
              const Spacer(),
              FilledButton.icon(
                key: _topAddKey,
                onPressed: () => _showImportMenu(_topAddKey),
                icon: const Icon(Icons.add_rounded, size: 18),
                label: const Text('导入'),
              ),
            ],
          ),
        ),
        Padding(
          padding: const EdgeInsets.symmetric(horizontal: KansoSpacing.s20),
          child: TextField(
            onChanged: (v) => setState(() => _query = v.trim()),
            decoration: InputDecoration(
              hintText: '搜索节点名称或协议',
              prefixIcon: const Icon(Icons.search_rounded, size: 18),
              isDense: true,
              filled: true,
              fillColor: t.surfaceSubtle,
              border: OutlineInputBorder(
                borderRadius: BorderRadius.circular(KansoRadii.control),
                borderSide: BorderSide.none,
              ),
            ),
          ),
        ),
        const SizedBox(height: KansoSpacing.s12),
        Expanded(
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
              : ListView.separated(
                  padding: const EdgeInsets.fromLTRB(
                    KansoSpacing.s20,
                    0,
                    KansoSpacing.s20,
                    104,
                  ),
                  itemCount: filtered.length,
                  separatorBuilder: (_, _) =>
                      const SizedBox(height: KansoSpacing.s8),
                  itemBuilder: (context, index) {
                    final node = filtered[index];
                    final selected =
                        _selectedNode?.endpointHashHex == node.endpointHashHex;
                    return KansoSolidCard(
                      padding: const EdgeInsets.symmetric(
                        horizontal: KansoSpacing.s16,
                        vertical: KansoSpacing.s12,
                      ),
                      onTap: () {
                        KansoHaptics.light();
                        setState(() => _selectedNode = node);
                        _openNodeEditor(node);
                      },
                      child: Row(
                        children: <Widget>[
                          Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: <Widget>[
                                Text(
                                  node.displayName,
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: KansoTypography.bodyPrimary(
                                    t.textPrimary,
                                  ),
                                ),
                                const SizedBox(height: 4),
                                Wrap(
                                  spacing: 6,
                                  children: <Widget>[
                                    KansoRuleChip(label: node.protocol),
                                    KansoRuleChip(label: node.security),
                                    KansoRuleChip(label: node.transport),
                                  ],
                                ),
                              ],
                            ),
                          ),
                          KansoSparkline(samples: node.sparkline),
                          const SizedBox(width: KansoSpacing.s12),
                          KansoLatencyBadge(
                            rttMs: node.rttMs,
                            isError: node.isError,
                          ),
                          if (selected) ...<Widget>[
                            const SizedBox(width: 8),
                            Icon(Icons.check_circle_rounded,
                                size: 16, color: t.accent),
                          ],
                        ],
                      ),
                    );
                  },
                ),
        ),
      ],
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
