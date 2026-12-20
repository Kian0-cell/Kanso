import 'dart:io' show Platform;

import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../design/kanso_design.dart';
import '../../state/kanso_ip_info.dart';
import '../../state/kanso_models.dart';
import '../../state/kanso_providers.dart';

/// Redesigned Overview dashboard (`总览`):
/// - Hero Control Card (pulsing power switch, active node, sliding RunMode pill)
/// - Real Exit & Local IP Card (query, mask toggle, copy, refresh)
/// - Live Speed & Throughput Waveform (`↑` / `↓` tabular figures + dual-series chart)
/// - Today's Traffic & Session Summary
/// - Recent Usage Timeline Preview (`→ 洞察 / 时间线`)
/// - Traffic Ranking Top 5 Preview (`→ 洞察 / 流量排行`)
/// - Pinned Proxy Groups Strip
///
/// Strictly zero fabricated IP addresses, rates, timeline events, or rankings.
class KansoOverviewPage extends ConsumerWidget {
  const KansoOverviewPage({
    super.key,
    required this.onOpenTrafficRanking,
    required this.onOpenTimeline,
    required this.onOpenNodes,
  });

  final VoidCallback onOpenTrafficRanking;
  final VoidCallback onOpenTimeline;
  final VoidCallback onOpenNodes;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final t = context.kanso;
    final state = ref.watch(kansoAppProvider);
    final notifier = ref.read(kansoAppProvider.notifier);
    final bridgeReady = ref.watch(kansoBridgeProvider).isReady;
    final isWide = MediaQuery.sizeOf(context).width >= 960;
    final isIos = !kIsWeb && Platform.isIOS;
    final showMemCapsule = isIos &&
        state.memBytes != null &&
        state.memBytes! >= 36 * 1024 * 1024;

    final heroCard = _StaggerReveal(
      delayMs: 0,
      motionTier: state.settings.motionTier,
      child: _HeroControlCard(
        state: state,
        onToggle: notifier.toggleConnection,
        onModeChanged: notifier.setRunMode,
      ),
    );
    final ipCard = _StaggerReveal(
      delayMs: 50,
      motionTier: state.settings.motionTier,
      child: _IpInfoCard(
        ipInfo: state.ipInfo,
        refreshing: state.ipRefreshing,
        masked: state.ipMasked,
        onRefresh: notifier.refreshIpInfo,
        onToggleMask: notifier.toggleIpMask,
      ),
    );
    final liveSpeedCard = _StaggerReveal(
      delayMs: 90,
      motionTier: state.settings.motionTier,
      child: _LiveSpeedCard(state: state),
    );
    final trafficCard = _StaggerReveal(
      delayMs: 130,
      motionTier: state.settings.motionTier,
      child: _TrafficSummaryCard(
        state: state,
        onTap: onOpenTrafficRanking,
      ),
    );
    final timelineCard = _StaggerReveal(
      delayMs: 170,
      motionTier: state.settings.motionTier,
      child: _TimelinePreviewCard(
        events: state.timelineEvents.take(5).toList(growable: false),
        onOpenAll: onOpenTimeline,
      ),
    );
    final rankingCard = _StaggerReveal(
      delayMs: 210,
      motionTier: state.settings.motionTier,
      child: _TrafficRankingPreviewCard(
        report: state.trafficReport,
        onOpenAll: onOpenTrafficRanking,
      ),
    );
    final pinnedCard = _StaggerReveal(
      delayMs: 250,
      motionTier: state.settings.motionTier,
      child: _PinnedGroupsCard(
        groups: state.groups.take(4).toList(growable: false),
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
      ),
    );

    return ListView(
      padding: const EdgeInsets.fromLTRB(
        KansoSpacing.s24,
        KansoSpacing.s20,
        KansoSpacing.s24,
        108,
      ),
      children: <Widget>[
        // Header Bar
        Row(
          children: <Widget>[
            Text('Kanso', style: KansoTypography.titlePage(t.textPrimary)),
            const SizedBox(width: KansoSpacing.s12),
            _StatusPill(state: state.connectionState),
            const Spacer(),
            if (showMemCapsule) ...<Widget>[
              KansoRuleChip(
                label: '内存 ${formatKansoBytes(state.memBytes)}',
                tone: KansoStatusKind.warn,
              ),
              const SizedBox(width: KansoSpacing.s8),
            ],
            KansoRuleChip(
              label: bridgeReady ? 'Xo 核心已就绪' : 'UI 独立模式',
              tone: bridgeReady
                  ? KansoStatusKind.good
                  : KansoStatusKind.neutral,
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
        const SizedBox(height: KansoSpacing.s20),

        // Bento Grid
        if (isWide) ...<Widget>[
          // Row 1: Hero + IP Card
          IntrinsicHeight(
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                Expanded(flex: 3, child: heroCard),
                const SizedBox(width: KansoSpacing.s16),
                Expanded(flex: 2, child: ipCard),
              ],
            ),
          ),
          const SizedBox(height: KansoSpacing.s16),
          // Row 2: Live Speed Waveform + Today Traffic
          IntrinsicHeight(
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                Expanded(flex: 3, child: liveSpeedCard),
                const SizedBox(width: KansoSpacing.s16),
                Expanded(flex: 2, child: trafficCard),
              ],
            ),
          ),
          const SizedBox(height: KansoSpacing.s16),
          // Row 3: Recent Timeline + Traffic Ranking Top 5
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Expanded(flex: 3, child: timelineCard),
              const SizedBox(width: KansoSpacing.s16),
              Expanded(flex: 2, child: rankingCard),
            ],
          ),
          const SizedBox(height: KansoSpacing.s16),
          pinnedCard,
        ] else ...<Widget>[
          heroCard,
          const SizedBox(height: KansoSpacing.s12),
          ipCard,
          const SizedBox(height: KansoSpacing.s12),
          liveSpeedCard,
          const SizedBox(height: KansoSpacing.s12),
          trafficCard,
          const SizedBox(height: KansoSpacing.s12),
          timelineCard,
          const SizedBox(height: KansoSpacing.s12),
          rankingCard,
          const SizedBox(height: KansoSpacing.s12),
          pinnedCard,
        ],
      ],
    );
  }
}

class _StatusPill extends StatelessWidget {
  const _StatusPill({required this.state});

  final KansoConnectionVisualState state;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final (label, tone) = switch (state) {
      KansoConnectionVisualState.disconnected => ('未连接', KansoStatusKind.neutral),
      KansoConnectionVisualState.connecting => ('连接中', KansoStatusKind.warn),
      KansoConnectionVisualState.connected => ('已连接', KansoStatusKind.good),
      KansoConnectionVisualState.error => ('需要处理', KansoStatusKind.error),
    };
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
      decoration: BoxDecoration(
        color: t.surface,
        borderRadius: BorderRadius.circular(KansoRadii.pill),
        border: Border.all(
          color: t.borderHairline,
          width: KansoRadii.hairlineWidth(context),
        ),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          KansoStatusDot(kind: tone),
          const SizedBox(width: 6),
          Text(
            label,
            style: KansoTypography.bodySecondary(t.textPrimary)
                .copyWith(fontSize: 12, fontWeight: FontWeight.w500),
          ),
        ],
      ),
    );
  }
}

class _StaggerReveal extends StatefulWidget {
  const _StaggerReveal({
    required this.delayMs,
    required this.motionTier,
    required this.child,
  });

  final int delayMs;
  final KansoMotionTier motionTier;
  final Widget child;

  @override
  State<_StaggerReveal> createState() => _StaggerRevealState();
}

class _StaggerRevealState extends State<_StaggerReveal> {
  bool _shown = false;

  @override
  void initState() {
    super.initState();
    if (widget.motionTier == KansoMotionTier.none) {
      _shown = true;
    } else {
      Future<void>.delayed(Duration(milliseconds: widget.delayMs), () {
        if (mounted) setState(() => _shown = true);
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final dur = KansoMotion.effectiveDuration(
      context,
      KansoMotion.durationWinDetail,
      tier: widget.motionTier,
    );
    if (dur == Duration.zero) return widget.child;
    return AnimatedOpacity(
      opacity: _shown ? 1.0 : 0.0,
      duration: dur,
      curve: KansoMotion.curveEaseOut,
      child: AnimatedSlide(
        offset: _shown ? Offset.zero : const Offset(0, 0.03),
        duration: dur,
        curve: KansoMotion.curveEaseOut,
        child: widget.child,
      ),
    );
  }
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
        mainAxisAlignment: MainAxisAlignment.spaceBetween,
        children: <Widget>[
          Row(
            children: <Widget>[
              KansoPowerSwitch(
                state: state.connectionState,
                onToggle: onToggle,
                size: 68,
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
                      style: KansoTypography.titleSection(t.textPrimary)
                          .copyWith(fontSize: 18),
                    ),
                    const SizedBox(height: 6),
                    Wrap(
                      spacing: 8,
                      runSpacing: 6,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      children: <Widget>[
                        KansoLatencyBadge(rttMs: state.activeNodeRttMs),
                        KansoRuleChip(label: '预设 ${state.rulePreset.label}'),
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
            height: 40,
          ),
          const SizedBox(height: KansoSpacing.s12),
          Row(
            children: <Widget>[
              Icon(Icons.tune_rounded, size: 14, color: t.textTertiary),
              const SizedBox(width: 6),
              Text(
                '传输：${state.settings.transportPreset.label}',
                style: KansoTypography.bodySecondary(t.textSecondary),
              ),
              const SizedBox(width: KansoSpacing.s16),
              Icon(Icons.hub_outlined, size: 14, color: t.textTertiary),
              const SizedBox(width: 6),
              Text(
                'TCP ${state.activeConns}',
                style: KansoTypography.metricInline(t.textSecondary),
              ),
              const SizedBox(width: KansoSpacing.s12),
              Text(
                'UDP ${state.udpSessions}',
                style: KansoTypography.metricInline(t.textSecondary),
              ),
            ],
          ),
        ],
      ),
    );
  }
}

class _IpInfoCard extends StatelessWidget {
  const _IpInfoCard({
    required this.ipInfo,
    required this.refreshing,
    required this.masked,
    required this.onRefresh,
    required this.onToggleMask,
  });

  final KansoIpSnapshot? ipInfo;
  final bool refreshing;
  final bool masked;
  final VoidCallback onRefresh;
  final VoidCallback onToggleMask;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final rawPublic = ipInfo?.publicIp;
    final shownPublic = masked
        ? KansoIpSnapshot.maskIp(rawPublic)
        : (rawPublic ?? '—');
    final shownLocal = masked
        ? KansoIpSnapshot.maskIp(ipInfo?.localIp)
        : (ipInfo?.localIp ?? '—');

    return KansoSolidCard(
      padding: const EdgeInsets.all(KansoSpacing.s20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Row(
            children: <Widget>[
              Icon(Icons.public_rounded, size: 16, color: t.accent),
              const SizedBox(width: 8),
              Text(
                '网络与 IP',
                style: KansoTypography.bodySecondary(t.textSecondary)
                    .copyWith(fontWeight: FontWeight.w600),
              ),
              const Spacer(),
              IconButton(
                iconSize: 16,
                visualDensity: VisualDensity.compact,
                tooltip: masked ? '显示 IP' : '隐藏 IP',
                onPressed: onToggleMask,
                icon: Icon(
                  masked
                      ? Icons.visibility_off_outlined
                      : Icons.visibility_outlined,
                  color: t.textSecondary,
                ),
              ),
              IconButton(
                iconSize: 16,
                visualDensity: VisualDensity.compact,
                tooltip: '刷新真实出口 IP',
                onPressed: refreshing ? null : onRefresh,
                icon: refreshing
                    ? SizedBox(
                        width: 14,
                        height: 14,
                        child: CircularProgressIndicator(
                          strokeWidth: 1.8,
                          color: t.accent,
                        ),
                      )
                    : Icon(Icons.refresh_rounded, color: t.textSecondary),
              ),
            ],
          ),
          const SizedBox(height: KansoSpacing.s12),
          Text(
            '出口 IP',
            style: KansoTypography.bodySecondary(t.textTertiary)
                .copyWith(fontSize: 12),
          ),
          const SizedBox(height: 4),
          Row(
            children: <Widget>[
              Expanded(
                child: Text(
                  shownPublic,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: KansoTypography.codeMono(t.textPrimary).copyWith(
                    fontSize: 20,
                    fontWeight: FontWeight.w600,
                    letterSpacing: -0.3,
                  ),
                ),
              ),
              if (rawPublic != null && !masked)
                IconButton(
                  iconSize: 15,
                  visualDensity: VisualDensity.compact,
                  tooltip: '复制出口 IP',
                  onPressed: () {
                    Clipboard.setData(ClipboardData(text: rawPublic));
                    KansoToast.show(
                      context,
                      message: '已复制出口 IP',
                      tone: KansoStatusKind.good,
                    );
                  },
                  icon: Icon(Icons.copy_rounded, color: t.textTertiary),
                ),
            ],
          ),
          const SizedBox(height: KansoSpacing.s12),
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
            decoration: BoxDecoration(
              color: t.surfaceSubtle,
              borderRadius: BorderRadius.circular(KansoRadii.inner),
            ),
            child: Column(
              children: <Widget>[
                _ipKv(t, '归属地', ipInfo?.locationLabel ?? '点击右上角刷新'),
                const SizedBox(height: 6),
                _ipKv(t, '运营商', ipInfo?.isp ?? (ipInfo?.error ?? '—')),
                const SizedBox(height: 6),
                _ipKv(t, '本地 IP', shownLocal),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _ipKv(KansoThemeTokens t, String k, String v) {
    return Row(
      children: <Widget>[
        SizedBox(
          width: 56,
          child: Text(
            k,
            style: KansoTypography.bodySecondary(t.textTertiary)
                .copyWith(fontSize: 12),
          ),
        ),
        Expanded(
          child: Text(
            v,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            textAlign: TextAlign.right,
            style: KansoTypography.codeMono(t.textPrimary)
                .copyWith(fontSize: 12),
          ),
        ),
      ],
    );
  }
}

class _LiveSpeedCard extends StatelessWidget {
  const _LiveSpeedCard({required this.state});

  final KansoAppState state;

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
              Icon(Icons.speed_rounded, size: 16, color: t.accent),
              const SizedBox(width: 8),
              Text(
                '实时网速',
                style: KansoTypography.bodySecondary(t.textSecondary)
                    .copyWith(fontWeight: FontWeight.w600),
              ),
              const Spacer(),
              Text(
                state.speedHistoryDown.isEmpty ? '等待采样' : '实时波形',
                style: KansoTypography.codeMono(t.textTertiary)
                    .copyWith(fontSize: 11),
              ),
            ],
          ),
          const SizedBox(height: KansoSpacing.s16),
          Row(
            children: <Widget>[
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      '↓ 下行',
                      style: KansoTypography.bodySecondary(t.chartDownload)
                          .copyWith(fontSize: 12, fontWeight: FontWeight.w600),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      formatKansoRate(state.downBps),
                      style: KansoTypography.metricHero(t.textPrimary)
                          .copyWith(fontSize: 24),
                    ),
                  ],
                ),
              ),
              Container(
                width: KansoRadii.hairlineWidth(context),
                height: 36,
                color: t.borderHairline,
              ),
              const SizedBox(width: KansoSpacing.s16),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      '↑ 上行',
                      style: KansoTypography.bodySecondary(t.chartUpload)
                          .copyWith(fontSize: 12, fontWeight: FontWeight.w600),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      formatKansoRate(state.upBps),
                      style: KansoTypography.metricHero(t.textPrimary)
                          .copyWith(fontSize: 24),
                    ),
                  ],
                ),
              ),
            ],
          ),
          const SizedBox(height: KansoSpacing.s12),
          KansoLiveSpeedChart(
            uploadSamples: state.speedHistoryUp,
            downloadSamples: state.speedHistoryDown,
            height: 110,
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
    final hasBytes = state.todayTotalBytes != null;
    final total = state.todayTotalBytes;
    return KansoSolidCard(
      padding: const EdgeInsets.all(KansoSpacing.s20),
      onTap: onTap,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Row(
            children: <Widget>[
              Icon(Icons.data_usage_rounded, size: 16, color: t.accent),
              const SizedBox(width: 8),
              Text(
                '今日流量',
                style: KansoTypography.bodySecondary(t.textSecondary)
                    .copyWith(fontWeight: FontWeight.w600),
              ),
              const Spacer(),
              Icon(Icons.chevron_right_rounded, size: 18, color: t.textTertiary),
            ],
          ),
          const SizedBox(height: KansoSpacing.s16),
          Text(
            hasBytes ? formatKansoBytes(total) : '—',
            style: KansoTypography.metricHero(t.textPrimary).copyWith(
              fontSize: 30,
              fontWeight: FontWeight.w500,
            ),
          ),
          const SizedBox(height: 6),
          Text(
            hasBytes ? '统计源自私有 xo-stats.db' : '产生连接流量后自动汇总',
            style: KansoTypography.bodySecondary(t.textTertiary)
                .copyWith(fontSize: 12),
          ),
          const SizedBox(height: KansoSpacing.s20),
          ClipRRect(
            borderRadius: BorderRadius.circular(KansoRadii.pill),
            child: LinearProgressIndicator(
              minHeight: 6,
              value: hasBytes && total! > 0 ? 1.0 : 0.0,
              backgroundColor: t.surfaceSubtle,
              color: t.chartDownload,
            ),
          ),
          const SizedBox(height: KansoSpacing.s12),
          Row(
            children: <Widget>[
              Text(
                '上传 ${formatKansoRate(state.upBps)}',
                style: KansoTypography.codeMono(t.chartUpload)
                    .copyWith(fontSize: 11.5),
              ),
              const Spacer(),
              Text(
                '下载 ${formatKansoRate(state.downBps)}',
                style: KansoTypography.codeMono(t.chartDownload)
                    .copyWith(fontSize: 11.5),
              ),
            ],
          ),
        ],
      ),
    );
  }
}

class _TimelinePreviewCard extends StatelessWidget {
  const _TimelinePreviewCard({
    required this.events,
    required this.onOpenAll,
  });

  final List<KansoTimelineRow> events;
  final VoidCallback onOpenAll;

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
              Icon(Icons.timeline_rounded, size: 16, color: t.accent),
              const SizedBox(width: 8),
              Text(
                '使用时间线',
                style: KansoTypography.bodySecondary(t.textSecondary)
                    .copyWith(fontWeight: FontWeight.w600),
              ),
              const Spacer(),
              TextButton(
                onPressed: onOpenAll,
                child: const Text('查看全部'),
              ),
            ],
          ),
          const SizedBox(height: KansoSpacing.s8),
          if (events.isEmpty)
            Container(
              padding: const EdgeInsets.symmetric(vertical: 28, horizontal: 16),
              decoration: BoxDecoration(
                color: t.surfaceSubtle.withValues(alpha: 0.55),
                borderRadius: BorderRadius.circular(KansoRadii.inner),
              ),
              child: Column(
                children: <Widget>[
                  Icon(Icons.history_rounded, size: 22, color: t.textTertiary),
                  const SizedBox(height: 8),
                  Text(
                    '暂无连接时间线记录',
                    style: KansoTypography.bodyPrimary(t.textSecondary),
                  ),
                  const SizedBox(height: 2),
                  Text(
                    '开启代理并产生真实请求后，将实时显示域名、规则命中与出口。',
                    textAlign: TextAlign.center,
                    style: KansoTypography.bodySecondary(t.textTertiary)
                        .copyWith(fontSize: 12),
                  ),
                ],
              ),
            )
          else
            for (var i = 0; i < events.length; i++) ...<Widget>[
              _TimelineRowItem(row: events[i]),
              if (i < events.length - 1)
                Divider(height: 1, color: t.borderHairline),
            ],
        ],
      ),
    );
  }
}

class _TimelineRowItem extends StatelessWidget {
  const _TimelineRowItem({required this.row});

  final KansoTimelineRow row;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final tone = switch (row.action.toUpperCase()) {
      'PROXY' => KansoStatusKind.neutral,
      'DIRECT' => KansoStatusKind.good,
      'REJECT' => KansoStatusKind.error,
      _ => KansoStatusKind.warn,
    };
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 10),
      child: Row(
        children: <Widget>[
          KansoRuleChip(label: row.action, tone: tone),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  row.targetDisplay,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: KansoTypography.bodyPrimary(t.textPrimary),
                ),
                Text(
                  row.outboundLabel,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: KansoTypography.bodySecondary(t.textTertiary)
                      .copyWith(fontSize: 12),
                ),
              ],
            ),
          ),
          const SizedBox(width: 8),
          Text(
            formatKansoBytes(row.bytesUp + row.bytesDown),
            style: KansoTypography.codeMono(t.textSecondary)
                .copyWith(fontSize: 12),
          ),
        ],
      ),
    );
  }
}

class _TrafficRankingPreviewCard extends StatelessWidget {
  const _TrafficRankingPreviewCard({
    required this.report,
    required this.onOpenAll,
  });

  final KansoTrafficReport? report;
  final VoidCallback onOpenAll;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final entries = report?.entries.take(5).toList(growable: false) ??
        const <KansoTrafficRow>[];
    final maxBytes = entries.fold<int>(
      1,
      (acc, e) => (e.bytesUp + e.bytesDown) > acc
          ? (e.bytesUp + e.bytesDown)
          : acc,
    );

    return KansoSolidCard(
      padding: const EdgeInsets.all(KansoSpacing.s20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Row(
            children: <Widget>[
              Icon(Icons.leaderboard_rounded, size: 16, color: t.accent),
              const SizedBox(width: 8),
              Text(
                '流量排行 Top 5',
                style: KansoTypography.bodySecondary(t.textSecondary)
                    .copyWith(fontWeight: FontWeight.w600),
              ),
              const Spacer(),
              TextButton(
                onPressed: onOpenAll,
                child: const Text('详情'),
              ),
            ],
          ),
          const SizedBox(height: KansoSpacing.s8),
          if (entries.isEmpty)
            Container(
              padding: const EdgeInsets.symmetric(vertical: 28, horizontal: 16),
              decoration: BoxDecoration(
                color: t.surfaceSubtle.withValues(alpha: 0.55),
                borderRadius: BorderRadius.circular(KansoRadii.inner),
              ),
              child: Column(
                children: <Widget>[
                  Icon(Icons.bar_chart_rounded, size: 22, color: t.textTertiary),
                  const SizedBox(height: 8),
                  Text(
                    '暂无排行数据',
                    style: KansoTypography.bodyPrimary(t.textSecondary),
                  ),
                  const SizedBox(height: 2),
                  Text(
                    '按域名、进程、节点与动作自动聚合统计。',
                    textAlign: TextAlign.center,
                    style: KansoTypography.bodySecondary(t.textTertiary)
                        .copyWith(fontSize: 12),
                  ),
                ],
              ),
            )
          else
            for (final row in entries) ...<Widget>[
              Padding(
                padding: const EdgeInsets.symmetric(vertical: 7),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: <Widget>[
                    Row(
                      children: <Widget>[
                        Expanded(
                          child: Text(
                            row.key,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: KansoTypography.bodySecondary(t.textPrimary)
                                .copyWith(fontSize: 13),
                          ),
                        ),
                        const SizedBox(width: 8),
                        Text(
                          formatKansoBytes(row.bytesUp + row.bytesDown),
                          style: KansoTypography.codeMono(t.textSecondary)
                              .copyWith(fontSize: 11.5),
                        ),
                      ],
                    ),
                    const SizedBox(height: 5),
                    ClipRRect(
                      borderRadius: BorderRadius.circular(KansoRadii.pill),
                      child: LinearProgressIndicator(
                        minHeight: 5,
                        value: ((row.bytesUp + row.bytesDown) / maxBytes)
                            .clamp(0.04, 1.0),
                        backgroundColor: t.surfaceSubtle,
                        color: t.accent,
                      ),
                    ),
                  ],
                ),
              ),
            ],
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
      padding: const EdgeInsets.all(KansoSpacing.s20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Row(
            children: <Widget>[
              Icon(Icons.bookmarks_outlined, size: 16, color: t.accent),
              const SizedBox(width: 8),
              Text(
                '置顶策略分组',
                style: KansoTypography.bodySecondary(t.textSecondary)
                    .copyWith(fontWeight: FontWeight.w600),
              ),
              const Spacer(),
              TextButton(
                onPressed: onOpenNodes,
                child: const Text('管理节点'),
              ),
            ],
          ),
          if (groups.isEmpty)
            Padding(
              padding: const EdgeInsets.only(top: KansoSpacing.s4),
              child: Text(
                '暂无订阅分组 — 导入 Clash/Mihomo YAML 或节点 URI 后可在此快捷切换。',
                style: KansoTypography.bodySecondary(t.textTertiary),
              ),
            )
          else ...<Widget>[
            const SizedBox(height: KansoSpacing.s8),
            Wrap(
              spacing: 10,
              runSpacing: 10,
              children: <Widget>[
                for (final g in groups)
                  ActionChip(
                    avatar: g.failClosed
                        ? Icon(Icons.lock_outline_rounded,
                            size: 14, color: t.textSecondary)
                        : null,
                    label: Text(
                      '${g.name} · ${g.selectedMember ?? '${g.memberCount} 项'}',
                    ),
                    onPressed: () => onPick(g),
                  ),
              ],
            ),
          ],
        ],
      ),
    );
  }
}
