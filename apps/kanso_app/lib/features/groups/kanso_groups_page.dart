import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../design/kanso_design.dart';
import '../../state/kanso_models.dart';
import '../../state/kanso_providers.dart';

/// Dedicated Strategy Groups page (`策略组`):
/// manage routing groups (`select` / `url-test` / `fallback` / `load-balance`),
/// inspect and switch active member nodes with live RTT badges, and auto-pick
/// the lowest-latency healthy node.
class KansoGroupsPage extends ConsumerStatefulWidget {
  const KansoGroupsPage({super.key});

  @override
  ConsumerState<KansoGroupsPage> createState() => _KansoGroupsPageState();
}

class _KansoGroupsPageState extends ConsumerState<KansoGroupsPage> {
  String? _selectedGroupName;
  bool _testingAll = false;

  String _kindLabel(String kind) {
    switch (kind.toLowerCase()) {
      case 'url-test':
      case 'urltest':
        return '自动测速';
      case 'fallback':
        return '故障转移';
      case 'load-balance':
      case 'loadbalance':
        return '负载均衡';
      case 'select':
      default:
        return '手动选择';
    }
  }

  String _kindDesc(String kind) {
    switch (kind.toLowerCase()) {
      case 'url-test':
      case 'urltest':
        return '自动按实测单 RTT 延迟挑选最快可用节点';
      case 'fallback':
        return '按顺序检测，主节点异常时自动无缝切换至备用节点';
      case 'load-balance':
        return '将并发会话分散至组内多个健康节点以均衡带宽';
      case 'select':
      default:
        return '手动指定该策略组的出口节点，切换后立即无感热重载';
    }
  }

  IconData _kindIcon(String kind) {
    switch (kind.toLowerCase()) {
      case 'url-test':
      case 'urltest':
        return Icons.speed_rounded;
      case 'fallback':
        return Icons.shield_outlined;
      case 'load-balance':
        return Icons.balance_rounded;
      case 'select':
      default:
        return Icons.touch_app_rounded;
    }
  }

  Future<void> _testAllAndOptionallyPick({String? pickForGroup}) async {
    if (_testingAll) return;
    final notifier = ref.read(kansoAppProvider.notifier);
    final nodes = ref.read(kansoAppProvider).nodes;
    if (nodes.isEmpty) {
      KansoToast.show(
        context,
        message: '暂无可测速的代理节点，请先前往「节点」导入配置',
        tone: KansoStatusKind.warn,
      );
      return;
    }
    setState(() => _testingAll = true);
    try {
      await notifier.probeAllNodes(measureSpeed: false);
      if (!mounted) return;
      if (pickForGroup != null) {
        final best = await notifier.autoSelectFastestInGroup(pickForGroup);
        if (!mounted) return;
        KansoToast.show(
          context,
          message: best != null
              ? '已为「$pickForGroup」优选最快节点：${best.displayName} (${best.rttMs} ms)'
              : '未检测到可用节点，请检查网络或节点配置',
          tone: best != null ? KansoStatusKind.good : KansoStatusKind.warn,
        );
      } else {
        final okCnt = ref
            .read(kansoAppProvider)
            .nodes
            .where((n) => !n.isError && n.rttMs != null)
            .length;
        KansoToast.show(
          context,
          message: '策略组并发测延迟完成：$okCnt / ${nodes.length} 可用',
          tone: okCnt > 0 ? KansoStatusKind.good : KansoStatusKind.warn,
        );
      }
    } finally {
      if (mounted) setState(() => _testingAll = false);
    }
  }

  void _openCreateGroupSheet() {
    final nameCtrl = TextEditingController();
    var kind = 'select';
    var failClosed = false;

    KansoInsetSheet.show<void>(
      context,
      title: '新建策略组',
      child: StatefulBuilder(
        builder: (sheetCtx, setSheetState) {
          final t = sheetCtx.kanso;
          return Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              Text(
                '策略组名称',
                style: KansoTypography.bodySecondary(t.textSecondary)
                    .copyWith(fontSize: 12, fontWeight: FontWeight.w600),
              ),
              const SizedBox(height: 6),
              TextField(
                controller: nameCtrl,
                autofocus: true,
                decoration: const InputDecoration(
                  hintText: '例如：自动优选 / 流媒体 / AI 服务',
                ),
              ),
              const SizedBox(height: 14),
              Text(
                '调度策略',
                style: KansoTypography.bodySecondary(t.textSecondary)
                    .copyWith(fontSize: 12, fontWeight: FontWeight.w600),
              ),
              const SizedBox(height: 8),
              KansoSegmentedPill<String>(
                height: 34,
                items: const <KansoSegmentItem<String>>[
                  KansoSegmentItem(value: 'select', label: '手动'),
                  KansoSegmentItem(value: 'url-test', label: '自动测速'),
                  KansoSegmentItem(value: 'fallback', label: '故障转移'),
                  KansoSegmentItem(value: 'load-balance', label: '均衡'),
                ],
                selected: kind,
                onChanged: (v) => setSheetState(() => kind = v),
              ),
              const SizedBox(height: 8),
              Text(
                _kindDesc(kind),
                style: KansoTypography.bodySecondary(t.textTertiary)
                    .copyWith(fontSize: 11.5),
              ),
              const SizedBox(height: 12),
              Row(
                children: <Widget>[
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: <Widget>[
                        Text(
                          '严格闭环 (Fail-Closed)',
                          style: KansoTypography.bodySecondary(t.textPrimary)
                              .copyWith(fontSize: 12.5, fontWeight: FontWeight.w500),
                        ),
                        Text(
                          '组内全部节点不可用时直接拒绝连接，防止回退直连泄漏',
                          style: KansoTypography.bodySecondary(t.textTertiary)
                              .copyWith(fontSize: 11),
                        ),
                      ],
                    ),
                  ),
                  KansoToggleSwitch(
                    value: failClosed,
                    onChanged: (v) => setSheetState(() => failClosed = v),
                  ),
                ],
              ),
              const SizedBox(height: 18),
              Row(
                children: <Widget>[
                  KansoActionButton(
                    label: '取消',
                    onPressed: () => Navigator.of(sheetCtx).pop(),
                  ),
                  const Spacer(),
                  KansoActionButton(
                    label: '创建策略组',
                    icon: Icons.add_rounded,
                    primary: true,
                    onPressed: () {
                      final name = nameCtrl.text.trim();
                      if (name.isEmpty) return;
                      ref.read(kansoAppProvider.notifier).addStrategyGroup(
                            name: name,
                            kind: kind,
                            failClosed: failClosed,
                          );
                      setState(() => _selectedGroupName = name);
                      Navigator.of(sheetCtx).pop();
                      KansoToast.show(
                        context,
                        message: '已创建策略组「$name」',
                        tone: KansoStatusKind.good,
                      );
                    },
                  ),
                ],
              ),
            ],
          );
        },
      ),
    ).whenComplete(() {
      WidgetsBinding.instance.addPostFrameCallback((_) => nameCtrl.dispose());
    });
  }

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final state = ref.watch(kansoAppProvider);
    final notifier = ref.read(kansoAppProvider.notifier);
    final isWide = MediaQuery.sizeOf(context).width >= 900;

    final effectiveGroups = state.groups.isNotEmpty
        ? state.groups
        : <KansoProxyGroup>[
            KansoProxyGroup(
              name: 'PROXY',
              kind: 'select',
              memberCount: state.nodes.length + 2,
              selectedMember: state.activeNodeName ??
                  (state.nodes.isNotEmpty
                      ? state.nodes.first.displayName
                      : 'DIRECT'),
            ),
          ];

    final activeGroup = effectiveGroups.firstWhere(
      (g) => g.name == _selectedGroupName,
      orElse: () => effectiveGroups.first,
    );

    final healthyNodes = state.nodes
        .where((n) => !n.isError && n.rttMs != null)
        .toList(growable: false)
      ..sort((a, b) => a.rttMs!.compareTo(b.rttMs!));
    final fastestNode = healthyNodes.isNotEmpty ? healthyNodes.first : null;

    final header = Row(
      children: <Widget>[
        Text('策略组', style: KansoTypography.titlePage(t.textPrimary)),
        const SizedBox(width: 10),
        KansoRuleChip(label: '${effectiveGroups.length} 组'),
        const Spacer(),
        KansoActionButton(
          label: _testingAll ? '测速中…' : '测速选优',
          icon: Icons.bolt_rounded,
          loading: _testingAll,
          onPressed: _testingAll
              ? null
              : () => _testAllAndOptionallyPick(pickForGroup: activeGroup.name),
        ),
        const SizedBox(width: 8),
        KansoActionButton(
          label: '新建策略组',
          icon: Icons.add_rounded,
          primary: true,
          onPressed: _openCreateGroupSheet,
        ),
      ],
    );

    final summaryStrip = isWide
        ? Row(
            children: <Widget>[
              Expanded(
                child: _SummaryMetricCard(
                  icon: Icons.alt_route_rounded,
                  label: '全局分流模式',
                  child: KansoSegmentedPill<KansoRunMode>(
                    height: 30,
                    items: const <KansoSegmentItem<KansoRunMode>>[
                      KansoSegmentItem(value: KansoRunMode.rule, label: '分流'),
                      KansoSegmentItem(
                          value: KansoRunMode.global, label: '全局'),
                      KansoSegmentItem(
                          value: KansoRunMode.direct, label: '直连'),
                    ],
                    selected: state.runMode,
                    onChanged: (m) => unawaited(notifier.setRunMode(m)),
                  ),
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: _SummaryMetricCard(
                  icon: Icons.hub_outlined,
                  label: '当前主出站',
                  child: Row(
                    children: <Widget>[
                      Expanded(
                        child: Text(
                          state.activeNodeName ?? '未选择',
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: KansoTypography.bodyPrimary(t.textPrimary)
                              .copyWith(
                            fontSize: 13.5,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                      ),
                      if (state.activeNodeRttMs != null) ...<Widget>[
                        const SizedBox(width: 8),
                        KansoQualityBadge(
                          rttMs: state.activeNodeRttMs,
                          compact: true,
                        ),
                        const SizedBox(width: 6),
                        Text(
                          '${state.activeNodeRttMs} ms',
                          style: KansoTypography.codeMono(t.statusGood)
                              .copyWith(fontSize: 12),
                        ),
                      ],
                    ],
                  ),
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: _SummaryMetricCard(
                  icon: Icons.speed_rounded,
                  label: '实测最优节点',
                  child: Row(
                    children: <Widget>[
                      Expanded(
                        child: Text(
                          fastestNode?.displayName ?? '点击「测速选优」检测',
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: KansoTypography.bodyPrimary(
                            fastestNode != null
                                ? t.textPrimary
                                : t.textTertiary,
                          ).copyWith(
                            fontSize: 13,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                      ),
                      if (fastestNode?.rttMs != null) ...<Widget>[
                        const SizedBox(width: 6),
                        KansoRuleChip(
                          label: '${fastestNode!.rttMs} ms',
                          tone: KansoStatusKind.good,
                        ),
                      ],
                    ],
                  ),
                ),
              ),
            ],
          )
        : Column(
            children: <Widget>[
              _SummaryMetricCard(
                icon: Icons.alt_route_rounded,
                label: '全局分流模式',
                child: KansoSegmentedPill<KansoRunMode>(
                  height: 30,
                  items: const <KansoSegmentItem<KansoRunMode>>[
                    KansoSegmentItem(value: KansoRunMode.rule, label: '分流'),
                    KansoSegmentItem(value: KansoRunMode.global, label: '全局'),
                    KansoSegmentItem(value: KansoRunMode.direct, label: '直连'),
                  ],
                  selected: state.runMode,
                  onChanged: (m) => unawaited(notifier.setRunMode(m)),
                ),
              ),
            ],
          );

    final groupListWidget = Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        for (var i = 0; i < effectiveGroups.length; i++) ...<Widget>[
          _GroupListTile(
            group: effectiveGroups[i],
            kindLabel: _kindLabel(effectiveGroups[i].kind),
            kindIcon: _kindIcon(effectiveGroups[i].kind),
            selected: effectiveGroups[i].name == activeGroup.name,
            canDelete: effectiveGroups[i].name.toUpperCase() != 'PROXY' &&
                state.groups.length > 1,
            onTap: () =>
                setState(() => _selectedGroupName = effectiveGroups[i].name),
            onDelete: () {
              notifier.removeStrategyGroup(effectiveGroups[i].name);
              if (_selectedGroupName == effectiveGroups[i].name) {
                setState(() => _selectedGroupName = null);
              }
            },
          ),
          if (i + 1 < effectiveGroups.length) const SizedBox(height: 10),
        ],
      ],
    );

    final selectedMember = activeGroup.selectedMember ??
        state.activeNodeName ??
        (state.nodes.isNotEmpty ? state.nodes.first.displayName : 'DIRECT');

    final memberDetailPane = KansoSolidCard(
      padding: const EdgeInsets.all(KansoSpacing.s20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Row(
            children: <Widget>[
              Container(
                width: 36,
                height: 36,
                decoration: BoxDecoration(
                  color: t.accentSoft,
                  borderRadius: BorderRadius.circular(10),
                ),
                child: Icon(
                  _kindIcon(activeGroup.kind),
                  size: 18,
                  color: t.accent,
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Row(
                      children: <Widget>[
                        Text(
                          activeGroup.name,
                          style: KansoTypography.bodyPrimary(t.textPrimary)
                              .copyWith(
                            fontSize: 16,
                            fontWeight: FontWeight.w700,
                          ),
                        ),
                        const SizedBox(width: 8),
                        KansoRuleChip(
                          label: _kindLabel(activeGroup.kind),
                          tone: KansoStatusKind.good,
                        ),
                        if (activeGroup.failClosed) ...<Widget>[
                          const SizedBox(width: 6),
                          const KansoRuleChip(
                            label: 'Fail-Closed',
                            tone: KansoStatusKind.warn,
                          ),
                        ],
                      ],
                    ),
                    const SizedBox(height: 2),
                    Text(
                      _kindDesc(activeGroup.kind),
                      style: KansoTypography.bodySecondary(t.textTertiary)
                          .copyWith(fontSize: 12),
                    ),
                  ],
                ),
              ),
              KansoActionButton(
                label: '测组内延迟',
                icon: Icons.network_check_rounded,
                loading: _testingAll,
                onPressed: _testingAll
                    ? null
                    : () => _testAllAndOptionallyPick(),
              ),
            ],
          ),
          const SizedBox(height: 16),
          Divider(height: 1, color: t.borderHairline),
          const SizedBox(height: 16),
          LayoutBuilder(
            builder: (ctx, c) {
              final cols = c.maxWidth >= 680 ? 3 : (c.maxWidth >= 420 ? 2 : 1);
              final tileW = (c.maxWidth - (cols - 1) * 12) / cols;
              return Wrap(
                spacing: 12,
                runSpacing: 12,
                children: <Widget>[
                  for (final node in state.nodes)
                    SizedBox(
                      width: tileW,
                      child: _MemberNodeTile(
                        title: node.displayName,
                        subtitle:
                            '${node.protocol.toUpperCase()} · ${node.transport}',
                        monogram: node.protocol.isNotEmpty
                            ? node.protocol[0].toUpperCase()
                            : 'N',
                        selected: selectedMember == node.displayName,
                        rttMs: node.rttMs,
                        isError: node.isError,
                        testing:
                            state.testingNodeHashes.contains(node.endpointHashHex),
                        onTap: () {
                          unawaited(
                            notifier.selectGroupMember(
                              activeGroup.name,
                              node.displayName,
                            ),
                          );
                          KansoToast.show(
                            context,
                            message:
                                '策略组「${activeGroup.name}」已切换至 ${node.displayName}',
                            tone: KansoStatusKind.good,
                          );
                        },
                        onProbe: () => unawaited(
                          notifier.probeNode(node, measureSpeed: false),
                        ),
                      ),
                    ),
                  SizedBox(
                    width: tileW,
                    child: _MemberNodeTile(
                      title: 'DIRECT',
                      subtitle: '本地网络直连出站',
                      monogram: '直',
                      selected: selectedMember == 'DIRECT',
                      isBuiltin: true,
                      onTap: () {
                        unawaited(
                          notifier.selectGroupMember(activeGroup.name, 'DIRECT'),
                        );
                        KansoToast.show(
                          context,
                          message: '策略组「${activeGroup.name}」已切换为 DIRECT 直连',
                          tone: KansoStatusKind.good,
                        );
                      },
                    ),
                  ),
                  SizedBox(
                    width: tileW,
                    child: _MemberNodeTile(
                      title: 'REJECT',
                      subtitle: '直接拦截并丢弃连接',
                      monogram: '拒',
                      selected: selectedMember == 'REJECT',
                      isBuiltin: true,
                      onTap: () {
                        unawaited(
                          notifier.selectGroupMember(activeGroup.name, 'REJECT'),
                        );
                        KansoToast.show(
                          context,
                          message: '策略组「${activeGroup.name}」已切换为 REJECT 拦截',
                          tone: KansoStatusKind.warn,
                        );
                      },
                    ),
                  ),
                ],
              );
            },
          ),
        ],
      ),
    );

    return ListView(
      padding: EdgeInsets.fromLTRB(
        isWide ? KansoSpacing.s24 : KansoSpacing.s16,
        KansoSpacing.s16,
        isWide ? KansoSpacing.s24 : KansoSpacing.s16,
        isWide ? KansoSpacing.s24 : 104,
      ),
      children: <Widget>[
        KansoEntranceTransition(
          index: 0,
          motionTier: state.settings.motionTier,
          child: header,
        ),
        const SizedBox(height: KansoSpacing.s16),
        KansoEntranceTransition(
          index: 1,
          motionTier: state.settings.motionTier,
          child: summaryStrip,
        ),
        const SizedBox(height: KansoSpacing.s16),
        if (isWide)
          KansoEntranceTransition(
            index: 2,
            motionTier: state.settings.motionTier,
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                SizedBox(width: 272, child: groupListWidget),
                const SizedBox(width: 14),
                Expanded(
                  child: KansoTabTransition(
                    childKey: ValueKey<String>(activeGroup.name),
                    motionTier: state.settings.motionTier,
                    child: memberDetailPane,
                  ),
                ),
              ],
            ),
          )
        else ...<Widget>[
          KansoEntranceTransition(
            index: 2,
            motionTier: state.settings.motionTier,
            child: groupListWidget,
          ),
          const SizedBox(height: 14),
          KansoTabTransition(
            childKey: ValueKey<String>(activeGroup.name),
            motionTier: state.settings.motionTier,
            child: memberDetailPane,
          ),
        ],
      ],
    );
  }
}

class _SummaryMetricCard extends StatelessWidget {
  const _SummaryMetricCard({
    required this.icon,
    required this.label,
    required this.child,
  });

  final IconData icon;
  final String label;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    return KansoSolidCard(
      padding: const EdgeInsets.all(KansoSpacing.s16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            children: <Widget>[
              Icon(icon, size: 14, color: t.textTertiary),
              const SizedBox(width: 6),
              Text(
                label,
                style: KansoTypography.bodySecondary(t.textSecondary)
                    .copyWith(fontSize: 12),
              ),
            ],
          ),
          const SizedBox(height: 10),
          child,
        ],
      ),
    );
  }
}

class _GroupListTile extends StatelessWidget {
  const _GroupListTile({
    required this.group,
    required this.kindLabel,
    required this.kindIcon,
    required this.selected,
    required this.canDelete,
    required this.onTap,
    required this.onDelete,
  });

  final KansoProxyGroup group;
  final String kindLabel;
  final IconData kindIcon;
  final bool selected;
  final bool canDelete;
  final VoidCallback onTap;
  final VoidCallback onDelete;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    return KansoSolidCard(
      selected: selected,
      padding: const EdgeInsets.all(14),
      onTap: onTap,
      child: Row(
        children: <Widget>[
          Container(
            width: 34,
            height: 34,
            decoration: BoxDecoration(
              color: selected ? t.accentSoft : t.surfaceSubtle,
              borderRadius: BorderRadius.circular(10),
            ),
            child: Icon(
              kindIcon,
              size: 17,
              color: selected ? t.accent : t.textSecondary,
            ),
          ),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Row(
                  children: <Widget>[
                    Expanded(
                      child: Text(
                        group.name,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: KansoTypography.bodyPrimary(t.textPrimary)
                            .copyWith(
                          fontSize: 13.5,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                    ),
                    Text(
                      kindLabel,
                      style: KansoTypography.codeMono(
                        selected ? t.accent : t.textTertiary,
                      ).copyWith(fontSize: 10.5),
                    ),
                  ],
                ),
                const SizedBox(height: 3),
                Text(
                  group.selectedMember != null
                      ? '当前：${group.selectedMember}'
                      : '${group.memberCount} 个候选出口',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: KansoTypography.bodySecondary(t.textSecondary)
                      .copyWith(fontSize: 11.5),
                ),
              ],
            ),
          ),
          if (canDelete) ...<Widget>[
            const SizedBox(width: 4),
            IconButton(
              icon: Icon(
                Icons.delete_outline_rounded,
                size: 16,
                color: t.textTertiary,
              ),
              tooltip: '删除策略组',
              visualDensity: VisualDensity.compact,
              onPressed: onDelete,
            ),
          ],
        ],
      ),
    );
  }
}

class _MemberNodeTile extends StatelessWidget {
  const _MemberNodeTile({
    required this.title,
    required this.subtitle,
    required this.monogram,
    required this.selected,
    required this.onTap,
    this.rttMs,
    this.isError = false,
    this.testing = false,
    this.isBuiltin = false,
    this.onProbe,
  });

  final String title;
  final String subtitle;
  final String monogram;
  final bool selected;
  final VoidCallback onTap;
  final int? rttMs;
  final bool isError;
  final bool testing;
  final bool isBuiltin;
  final VoidCallback? onProbe;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    return KansoSolidCard(
      subtle: !selected,
      selected: selected,
      bordered: true,
      padding: const EdgeInsets.all(14),
      onTap: onTap,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            children: <Widget>[
              Container(
                width: 30,
                height: 30,
                decoration: BoxDecoration(
                  color: selected ? t.accent : t.surfaceElevated,
                  borderRadius: BorderRadius.circular(9),
                ),
                alignment: Alignment.center,
                child: Text(
                  monogram,
                  style: KansoTypography.codeMono(
                    selected ? t.onAccent : t.textSecondary,
                  ).copyWith(fontSize: 12, fontWeight: FontWeight.w700),
                ),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      title,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: KansoTypography.bodyPrimary(t.textPrimary)
                          .copyWith(fontSize: 13, fontWeight: FontWeight.w600),
                    ),
                    Text(
                      subtitle,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: KansoTypography.codeMono(t.textTertiary)
                          .copyWith(fontSize: 10.5),
                    ),
                  ],
                ),
              ),
              if (selected)
                Icon(Icons.check_circle_rounded, size: 16, color: t.accent),
            ],
          ),
          const SizedBox(height: 12),
          Row(
            children: <Widget>[
              if (isBuiltin)
                KansoRuleChip(
                  label: selected ? '当前策略' : '内置策略',
                  tone: selected
                      ? KansoStatusKind.good
                      : KansoStatusKind.neutral,
                )
              else if (testing)
                const KansoRuleChip(label: '测速中…')
              else if (rttMs != null && !isError) ...<Widget>[
                KansoQualityBadge(rttMs: rttMs, compact: true),
                const SizedBox(width: 6),
                Text(
                  '$rttMs ms',
                  style: KansoTypography.codeMono(
                    rttMs! <= 260
                        ? t.statusGood
                        : (rttMs! <= 500 ? t.statusWarn : t.statusError),
                  ).copyWith(fontSize: 11.5, fontWeight: FontWeight.w600),
                ),
              ] else if (isError)
                const KansoRuleChip(
                  label: '不可用',
                  tone: KansoStatusKind.error,
                )
              else
                const KansoRuleChip(label: '未测延迟'),
              const Spacer(),
              if (onProbe != null)
                InkWell(
                  borderRadius: BorderRadius.circular(8),
                  onTap: testing ? null : onProbe,
                  child: Padding(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 6,
                      vertical: 3,
                    ),
                    child: Icon(
                      Icons.speed_rounded,
                      size: 15,
                      color: t.textSecondary,
                    ),
                  ),
                ),
            ],
          ),
        ],
      ),
    );
  }
}
