import 'dart:io' show Platform;

import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../design/kanso_design.dart';
import '../../state/kanso_models.dart';
import '../../state/kanso_providers.dart';

/// Overview page (`总览`): strictly `<= 3` solid content blocks, 2-column Bento
/// on Windows `>= 960px`, real `—` readouts when no live traffic exists.
class KansoOverviewPage extends ConsumerWidget {
  const KansoOverviewPage({
    super.key,
    required this.onOpenTrafficRanking,
    required this.onOpenNodes,
  });

  final VoidCallback onOpenTrafficRanking;
  final VoidCallback onOpenNodes;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final t = context.kanso;
    final state = ref.watch(kansoAppProvider);
    final notifier = ref.read(kansoAppProvider.notifier);
    final isWide = MediaQuery.sizeOf(context).width >= 960;
    final isIos = !kIsWeb && Platform.isIOS;
    final showMemCapsule = isIos &&
        state.memBytes != null &&
        state.memBytes! >= 36 * 1024 * 1024;

    final heroCard = _HeroControlCard(
      state: state,
      onToggle: notifier.toggleConnection,
      onModeChanged: notifier.setRunMode,
    );
    final trafficCard = _TrafficSummaryCard(
      state: state,
      onTap: onOpenTrafficRanking,
    );
    final pinnedCard = _PinnedGroupsCard(
      groups: state.groups.take(2).toList(growable: false),
      onOpenNodes: onOpenNodes,
      onPick: (group) {
        KansoInsetSheet.show<void>(
          context,
          title: group.name,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              Text(
                '当前策略组共 ${group.memberCount} 个成员。',
                style: KansoTypography.bodySecondary(t.textSecondary),
              ),
              const SizedBox(height: KansoSpacing.s12),
              FilledButton(
                onPressed: () {
                  Navigator.of(context).pop();
                  onOpenNodes();
                },
                child: const Text('前往节点页管理'),
              ),
            ],
          ),
        );
      },
    );

    return ListView(
      padding: const EdgeInsets.fromLTRB(
        KansoSpacing.s20,
        KansoSpacing.s16,
        KansoSpacing.s20,
        104,
      ),
      children: <Widget>[
        Row(
          children: <Widget>[
            Text('Kanso', style: KansoTypography.titlePage(t.textPrimary)),
            const SizedBox(width: KansoSpacing.s8),
            Text(
              _statusLabel(state.connectionState),
              style: KansoTypography.bodySecondary(t.textSecondary),
            ),
            const Spacer(),
            if (showMemCapsule)
              KansoRuleChip(
                label: '内存 ${formatKansoBytes(state.memBytes)}',
                tone: KansoStatusKind.warn,
              ),
          ],
        ),
        if (state.lastBannerMessage != null) ...<Widget>[
          const SizedBox(height: KansoSpacing.s12),
          KansoInlineBanner(
            message: state.lastBannerMessage!,
            tone: state.connectionState == KansoConnectionVisualState.error
                ? KansoStatusKind.error
                : KansoStatusKind.warn,
            onDismiss: notifier.dismissBanner,
          ),
        ],
        const SizedBox(height: KansoSpacing.s16),
        if (isWide)
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Expanded(flex: 3, child: heroCard),
              const SizedBox(width: KansoSpacing.s16),
              Expanded(
                flex: 2,
                child: Column(
                  children: <Widget>[
                    trafficCard,
                    const SizedBox(height: KansoSpacing.s16),
                    pinnedCard,
                  ],
                ),
              ),
            ],
          )
        else ...<Widget>[
          heroCard,
          const SizedBox(height: KansoSpacing.s12),
          trafficCard,
          const SizedBox(height: KansoSpacing.s12),
          pinnedCard,
        ],
      ],
    );
  }

  static String _statusLabel(KansoConnectionVisualState s) => switch (s) {
        KansoConnectionVisualState.disconnected => '未连接',
        KansoConnectionVisualState.connecting => '连接中',
        KansoConnectionVisualState.connected => '已连接',
        KansoConnectionVisualState.error => '异常',
      };
}

class _HeroControlCard extends StatelessWidget {
  const _HeroControlCard({
    required this.state,
    required this.onToggle,
    required this.onModeChanged,
  });

  final KansoAppState state;
  final VoidCallback onToggle;
  final ValueChanged<KansoRunMode> onModeChanged;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    return KansoSolidCard(
      padding: const EdgeInsets.all(KansoSpacing.s20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Row(
            children: <Widget>[
              KansoPowerSwitch(
                state: state.connectionState,
                onToggle: onToggle,
                motionTier: state.settings.motionTier,
              ),
              const SizedBox(width: KansoSpacing.s16),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      state.activeNodeName ?? '未选择出口节点',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: KansoTypography.titleSection(t.textPrimary),
                    ),
                    const SizedBox(height: KansoSpacing.s4),
                    Row(
                      children: <Widget>[
                        KansoLatencyBadge(rttMs: state.activeNodeRttMs),
                        const SizedBox(width: KansoSpacing.s12),
                        Text(
                          'gen ${state.activeGen}',
                          style: KansoTypography.codeMono(t.textTertiary),
                        ),
                      ],
                    ),
                  ],
                ),
              ),
            ],
          ),
          const SizedBox(height: KansoSpacing.s20),
          KansoSegmentedPill<KansoRunMode>(
            items: const <KansoSegmentItem<KansoRunMode>>[
              KansoSegmentItem(value: KansoRunMode.rule, label: '分流'),
              KansoSegmentItem(value: KansoRunMode.global, label: '全局'),
              KansoSegmentItem(value: KansoRunMode.direct, label: '直连'),
            ],
            selected: state.runMode,
            onChanged: onModeChanged,
            motionTier: state.settings.motionTier,
          ),
          const SizedBox(height: KansoSpacing.s12),
          Row(
            children: <Widget>[
              Text(
                '预设：${state.rulePreset.label}',
                style: KansoTypography.bodySecondary(t.textSecondary),
              ),
              const SizedBox(width: KansoSpacing.s12),
              Text(
                '传输：${state.settings.transportPreset.label}',
                style: KansoTypography.bodySecondary(t.textSecondary),
              ),
              const Spacer(),
              Text(
                '连接 ${state.activeConns}',
                style: KansoTypography.metricInline(t.textSecondary),
              ),
            ],
          ),
        ],
      ),
    );
  }
}

class _TrafficSummaryCard extends StatelessWidget {
  const _TrafficSummaryCard({
    required this.state,
    required this.onTap,
  });

  final KansoAppState state;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    return KansoSolidCard(
      onTap: onTap,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Row(
            children: <Widget>[
              Text('今日流量', style: KansoTypography.bodySecondary(t.textSecondary)),
              const Spacer(),
              Icon(Icons.chevron_right_rounded, size: 16, color: t.textTertiary),
            ],
          ),
          const SizedBox(height: KansoSpacing.s8),
          Text(
            formatKansoBytes(state.todayTotalBytes),
            style: KansoTypography.metricHero(t.textPrimary),
          ),
          const SizedBox(height: KansoSpacing.s8),
          Row(
            children: <Widget>[
              Text(
                '↑ ${formatKansoRate(state.upBps)}',
                style: KansoTypography.metricInline(t.chartUpload),
              ),
              const SizedBox(width: KansoSpacing.s12),
              Text(
                '↓ ${formatKansoRate(state.downBps)}',
                style: KansoTypography.metricInline(t.chartDownload),
              ),
              const Spacer(),
              const KansoSparkline(samples: <double>[]),
            ],
          ),
        ],
      ),
    );
  }
}

class _PinnedGroupsCard extends StatelessWidget {
  const _PinnedGroupsCard({
    required this.groups,
    required this.onOpenNodes,
    required this.onPick,
  });

  final List<KansoProxyGroup> groups;
  final VoidCallback onOpenNodes;
  final ValueChanged<KansoProxyGroup> onPick;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    return KansoSolidCard(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Row(
            children: <Widget>[
              Text('置顶分组', style: KansoTypography.bodySecondary(t.textSecondary)),
              const Spacer(),
              TextButton(
                onPressed: onOpenNodes,
                child: const Text('管理节点'),
              ),
            ],
          ),
          if (groups.isEmpty)
            Padding(
              padding: const EdgeInsets.symmetric(vertical: KansoSpacing.s8),
              child: Text(
                '暂无订阅分组 — 请前往「节点」导入配置。',
                style: KansoTypography.bodySecondary(t.textTertiary),
              ),
            )
          else
            for (final g in groups)
              ListTile(
                contentPadding: EdgeInsets.zero,
                dense: true,
                title: Row(
                  children: <Widget>[
                    Flexible(
                      child: Text(
                        g.name,
                        style: KansoTypography.bodyPrimary(t.textPrimary),
                      ),
                    ),
                    if (g.failClosed) ...<Widget>[
                      const SizedBox(width: 6),
                      Icon(Icons.lock_outline_rounded,
                          size: 13, color: t.textSecondary),
                    ],
                  ],
                ),
                subtitle: Text(
                  g.selectedMember ?? '${g.memberCount} 项',
                  style: KansoTypography.bodySecondary(t.textSecondary),
                ),
                trailing: Icon(Icons.chevron_right_rounded,
                    size: 16, color: t.textTertiary),
                onTap: () => onPick(g),
              ),
        ],
      ),
    );
  }
}
