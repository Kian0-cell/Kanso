import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../design/kanso_design.dart';
import '../../state/kanso_models.dart';
import '../../state/kanso_providers.dart';

/// Nodes page (`节点`): search, import sheet, lossless 3-tab editor
/// (`基础 / 协议 / 安全与传输`), sparkline + latency badges + P50/P95 detail view.
class KansoNodesPage extends ConsumerStatefulWidget {
  const KansoNodesPage({super.key});

  @override
  ConsumerState<KansoNodesPage> createState() => _KansoNodesPageState();
}

class _KansoNodesPageState extends ConsumerState<KansoNodesPage> {
  String _query = '';
  KansoProxyNode? _selectedNode;

  void _openImportSheet() {
    final controller = TextEditingController();
    KansoInsetSheet.show<void>(
      context,
      title: '导入订阅或节点 URI',
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Text(
            '支持 Clash/Mihomo YAML、VLESS / SS / Trojan / Hysteria2 URI 或 Base64 文本。',
            style: KansoTypography.bodySecondary(context.kanso.textSecondary),
          ),
          const SizedBox(height: KansoSpacing.s12),
          TextField(
            controller: controller,
            maxLines: 6,
            decoration: const InputDecoration(
              hintText: '粘贴 YAML 或 URI 内容...',
              border: OutlineInputBorder(),
            ),
          ),
          const SizedBox(height: KansoSpacing.s12),
          FilledButton(
            onPressed: () async {
              final raw = controller.text.trim();
              if (raw.isEmpty) return;
              final err = await ref
                  .read(kansoAppProvider.notifier)
                  .importSubscriptionText(raw);
              if (!mounted) return;
              Navigator.of(context).pop();
              KansoToast.show(
                context,
                message: err ?? '订阅已解析导入',
                tone: err == null
                    ? KansoStatusKind.good
                    : KansoStatusKind.error,
              );
            },
            child: const Text('解析并导入'),
          ),
        ],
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
              const Spacer(),
              FilledButton.icon(
                onPressed: _openImportSheet,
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
              ? KansoEmptyState(
                  icon: Icons.dns_outlined,
                  title: '暂无可用节点',
                  description: '导入 Clash/Mihomo YAML、URI 列表或 Base64 订阅后即可在此管理。',
                  actionLabel: '导入订阅',
                  onAction: _openImportSheet,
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
