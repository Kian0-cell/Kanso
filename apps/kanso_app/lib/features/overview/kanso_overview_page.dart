import 'dart:async';
import 'dart:io' show Platform;

import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../design/kanso_design.dart';
import '../../state/kanso_ip_info.dart';
import '../../state/kanso_models.dart';
import '../../state/kanso_providers.dart';
import '../../state/kanso_service_probe.dart';

enum _LiveTableTab { active, recent, dns }

/// High-density 4-row Bento Dashboard (`仪表盘`):
/// - Row 1: Hero Exit IP + Uptime + Power Switch | ↑ Upload | ↓ Download
/// - Row 2: Outbound & RunMode Strip | System Proxy Toggle | TUN Toggle
/// - Row 3: LAN IP + LAN Proxy | Profile Summary | Service Probes | Memory Usage
/// - Row 4: Live Connections / Recent Requests / DNS Table | Strategy Groups
///
/// Zero mock values: IP, LAN IP, RSS memory, and Google/GitHub probes are real.
class KansoOverviewPage extends ConsumerStatefulWidget {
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
  ConsumerState<KansoOverviewPage> createState() => _KansoOverviewPageState();
}

class _KansoOverviewPageState extends ConsumerState<KansoOverviewPage> {
  _LiveTableTab _tableTab = _LiveTableTab.active;
  Timer? _tickTimer;

  bool get _isTestEnv =>
      !kIsWeb && Platform.environment.containsKey('FLUTTER_TEST');

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted) return;
      final notifier = ref.read(kansoAppProvider.notifier);
      notifier.refreshMemory();
      if (!_isTestEnv) {
        unawaited(notifier.refreshIpInfo());
        unawaited(notifier.probeServices());
      }
    });
    if (!_isTestEnv) {
      _tickTimer = Timer.periodic(const Duration(seconds: 2), (_) {
        if (!mounted) return;
        ref.read(kansoAppProvider.notifier).refreshMemory();
      });
    }
  }

  @override
  void dispose() {
    _tickTimer?.cancel();
    super.dispose();
  }

  void _refreshAll() {
    final notifier = ref.read(kansoAppProvider.notifier);
    notifier.refreshMemory();
    unawaited(notifier.refreshIpInfo());
    unawaited(notifier.probeServices());
  }

  void _openMemoryInspector() {
    KansoInsetSheet.show<void>(
      context,
      title: '内存与内核详情',
      child: _MemoryInspectorSheet(
        onRefresh: () {
          ref.read(kansoAppProvider.notifier).refreshMemory();
        },
        onHotReload: () async {
          final err =
              await ref.read(kansoAppProvider.notifier).triggerHotReload();
          if (!mounted) return;
          final st = ref.read(kansoAppProvider);
          KansoToast.show(
            context,
            message: err ??
                (st.connectionState == KansoConnectionVisualState.connected
                    ? '已完成无感热重载（gen ${st.activeGen} · ${st.ruleCount} 规则）'
                    : '核心未启动，暂无活跃快照'),
            tone: err != null ? KansoStatusKind.error : KansoStatusKind.good,
          );
        },
        onClearHistory: () async {
          final ok = await KansoConfirmDialog.show(
            context,
            title: '清空历史流量与请求记录？',
            message: '将清空累计流量、峰值速率、最近请求、DNS 查询记录和分时段柱图，不会影响已保存的节点与设置。',
            confirmLabel: '确认清空',
            cancelLabel: '取消',
          );
          if (!ok || !mounted) return;
          ref.read(kansoAppProvider.notifier).clearHistory();
          Navigator.of(context).pop();
          KansoToast.show(
            context,
            message: '已清空历史统计与记录',
            tone: KansoStatusKind.good,
          );
        },
      ),
    );
  }

  void _openLanEnvSheet() {
    final state = ref.read(kansoAppProvider);
    final httpPort = state.settings.localMixedPort;
    final socksPort = httpPort + 1;
    final lanIp = state.ipInfo?.localIp;
    KansoInsetSheet.show<void>(
      context,
      title: '局域网与终端代理',
      child: _LanEnvSheet(
        httpPort: httpPort,
        socksPort: socksPort,
        lanIp: lanIp,
        allowLan: state.settings.allowLan,
        onToggleLan: (v) {
          ref.read(kansoAppProvider.notifier).toggleLanProxy(v);
        },
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final state = ref.watch(kansoAppProvider);
    final notifier = ref.read(kansoAppProvider.notifier);
    final bridgeReady = ref.watch(kansoBridgeProvider).isReady;
    final isWide = MediaQuery.sizeOf(context).width >= 980;
    final isIos = !kIsWeb && Platform.isIOS;
    final showMemCapsule = isIos &&
        state.memBytes != null &&
        state.memBytes! >= 36 * 1024 * 1024;

    final heroCard = _HeroIpCard(
      state: state,
      onToggle: notifier.toggleConnection,
      onRefreshIp: notifier.refreshIpInfo,
      onToggleMask: notifier.toggleIpMask,
    );
    final uploadCard = _SpeedMetricCard(
      label: '上传',
      icon: Icons.north_rounded,
      rateBps: state.upBps,
      peakBps: state.peakUpBps,
      totalBytes: state.totalUpBytes,
      samples: state.speedHistoryUp,
      tint: t.chartUpload,
    );
    final downloadCard = _SpeedMetricCard(
      label: '下载',
      icon: Icons.south_rounded,
      rateBps: state.downBps,
      peakBps: state.peakDownBps,
      totalBytes: state.totalDownBytes,
      samples: state.speedHistoryDown,
      tint: t.chartDownload,
    );

    final outboundStrip = _OutboundStripCard(
      state: state,
      onModeChanged: (m) => unawaited(notifier.setRunMode(m)),
      onSelectNode: (n) => unawaited(notifier.selectActiveNode(n)),
    );
    final sysProxyCard = _QuickSwitchCard(
      icon: Icons.alt_route_rounded,
      title: '系统代理',
      subtitle: '端口 ${state.settings.localMixedPort}',
      value: state.systemProxyEnabled,
      activeHighlight: true,
      onChanged: (v) async {
        final err = await notifier.toggleSystemProxy(v);
        if (!context.mounted) return;
        KansoToast.show(
          context,
          message: err ??
              (v
                  ? '已开启系统代理（127.0.0.1:${state.settings.localMixedPort}）'
                  : '已恢复并关闭系统代理'),
          tone: err != null
              ? KansoStatusKind.error
              : (v ? KansoStatusKind.good : KansoStatusKind.neutral),
        );
      },
    );
    final tunCard = _QuickSwitchCard(
      icon: Icons.shield_outlined,
      title: '虚拟网卡',
      subtitle: state.settings.useTunMode ? '已开启' : '已关闭',
      value: state.settings.useTunMode,
      activeHighlight: false,
      onChanged: (v) {
        notifier.toggleTunMode(v);
        KansoToast.show(
          context,
          message: v
              ? 'TUN 模式已标记开启（需管理员运行 xo-helper.exe --install）'
              : '已关闭虚拟网卡模式',
          tone: KansoStatusKind.neutral,
        );
      },
    );

    final lanCard = _LanIpCard(
      ipInfo: state.ipInfo,
      masked: state.ipMasked,
      allowLan: state.settings.allowLan,
      onToggleLan: notifier.toggleLanProxy,
      onTap: _openLanEnvSheet,
    );
    final profileCard = _ProfileCard(
      nodeCount: state.nodes.length,
      groupCount: state.groups.length,
      onTap: widget.onOpenNodes,
    );
    final serviceCard = _ServiceStatusCard(
      probes: state.serviceProbes,
      onRetest: notifier.probeServices,
    );
    final memoryCard = _MemoryCard(
      appRssBytes: state.appRssBytes,
      kernelMemBytes: state.memBytes,
      activeConns: state.activeConns,
      savedEventCount: state.timelineEvents.length,
      onTap: _openMemoryInspector,
    );

    final tableCard = _LiveConnectionTableCard(
      tab: _tableTab,
      onTabChanged: (tab) => setState(() => _tableTab = tab),
      activeConns: state.activeConns,
      activeConnList: state.activeConnList,
      recentEvents: state.timelineEvents,
      dnsQueries: state.dnsQueries,
      onOpenAll: widget.onOpenTimeline,
    );
    final groupCard = _StrategyGroupsCard(
      groups: state.groups,
      onOpenNodes: widget.onOpenNodes,
    );
    final quickActionsCard = _QuickActionsCard(
      testing: state.testingNodeHashes.isNotEmpty,
      reloading: state.isHotReloading,
      onProbeAll: () async {
        if (state.nodes.isEmpty) {
          widget.onOpenNodes();
          return;
        }
        await notifier.probeAllNodes(measureSpeed: false);
        if (!context.mounted) return;
        final okCnt = ref
            .read(kansoAppProvider)
            .nodes
            .where((n) => n.rttMs != null && !n.isError)
            .length;
        KansoToast.show(
          context,
          message: '并发测延迟完成：$okCnt / ${state.nodes.length} 可用',
          tone: okCnt > 0 ? KansoStatusKind.good : KansoStatusKind.warn,
        );
      },
      onHotReload: () async {
        final err = await notifier.triggerHotReload();
        if (!context.mounted) return;
        final latest = ref.read(kansoAppProvider);
        KansoToast.show(
          context,
          message: err ??
              (latest.connectionState == KansoConnectionVisualState.connected
                  ? '已热重载（gen ${latest.activeGen} · ${latest.ruleCount} 规则）'
                  : '核心未启动，启动后将自动应用配置'),
          tone: err != null ? KansoStatusKind.error : KansoStatusKind.good,
        );
      },
      onOpenEnv: _openLanEnvSheet,
      onOpenRanking: widget.onOpenTrafficRanking,
    );

    return ListView(
      padding: const EdgeInsets.fromLTRB(
        KansoSpacing.s20,
        KansoSpacing.s16,
        KansoSpacing.s20,
        96,
      ),
      children: <Widget>[
        // Header Row
        Row(
          children: <Widget>[
            Text('仪表盘', style: KansoTypography.titlePage(t.textPrimary)),
            const SizedBox(width: KansoSpacing.s12),
            KansoRuleChip(
              label: bridgeReady ? 'Xo 核心已就绪' : 'UI 独立模式',
              tone: bridgeReady
                  ? KansoStatusKind.good
                  : KansoStatusKind.neutral,
            ),
            if (state.connectionState == KansoConnectionVisualState.connected &&
                state.activeGen > 0) ...<Widget>[
              const SizedBox(width: KansoSpacing.s8),
              KansoRuleChip(
                label: state.isHotReloading
                    ? '热重载中…'
                    : 'gen ${state.activeGen} · ${state.ruleCount} 规则',
                tone: state.isHotReloading
                    ? KansoStatusKind.warn
                    : KansoStatusKind.neutral,
              ),
            ],
            if (showMemCapsule) ...<Widget>[
              const SizedBox(width: KansoSpacing.s8),
              KansoRuleChip(
                label: '内存 ${formatKansoBytes(state.memBytes)}',
                tone: KansoStatusKind.warn,
              ),
            ],
            const Spacer(),
            IconButton(
              tooltip: '刷新 IP、内存与连通性',
              onPressed: _refreshAll,
              icon: Container(
                width: 34,
                height: 34,
                decoration: BoxDecoration(
                  color: t.surface,
                  shape: BoxShape.circle,
                  border: Border.all(
                    color: t.borderHairline,
                    width: KansoRadii.hairlineWidth(context),
                  ),
                ),
                child: Icon(
                  Icons.refresh_rounded,
                  size: 17,
                  color: t.textSecondary,
                ),
              ),
            ),
            const SizedBox(width: 4),
            IconButton(
              tooltip: '导入节点 / 配置',
              onPressed: widget.onOpenNodes,
              icon: Container(
                width: 34,
                height: 34,
                decoration: BoxDecoration(
                  color: t.accent,
                  shape: BoxShape.circle,
                ),
                child: Icon(
                  Icons.add_rounded,
                  size: 18,
                  color: t.onAccent,
                ),
              ),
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

        if (isWide) ...<Widget>[
          // Row 1: Hero IP + Upload + Download
          KansoEntranceTransition(
            index: 0,
            motionTier: state.settings.motionTier,
            child: IntrinsicHeight(
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: <Widget>[
                  Expanded(flex: 2, child: heroCard),
                  const SizedBox(width: KansoSpacing.s12),
                  Expanded(child: uploadCard),
                  const SizedBox(width: KansoSpacing.s12),
                  Expanded(child: downloadCard),
                ],
              ),
            ),
          ),
          const SizedBox(height: KansoSpacing.s12),

          // Row 2: Outbound & Mode + System Proxy + TUN
          KansoEntranceTransition(
            index: 1,
            motionTier: state.settings.motionTier,
            child: IntrinsicHeight(
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: <Widget>[
                  Expanded(flex: 2, child: outboundStrip),
                  const SizedBox(width: KansoSpacing.s12),
                  Expanded(child: sysProxyCard),
                  const SizedBox(width: KansoSpacing.s12),
                  Expanded(child: tunCard),
                ],
              ),
            ),
          ),
          const SizedBox(height: KansoSpacing.s12),

          // Row 3: 4 Equal Utility Bento Cards
          KansoEntranceTransition(
            index: 2,
            motionTier: state.settings.motionTier,
            child: IntrinsicHeight(
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: <Widget>[
                  Expanded(child: lanCard),
                  const SizedBox(width: KansoSpacing.s12),
                  Expanded(child: profileCard),
                  const SizedBox(width: KansoSpacing.s12),
                  Expanded(child: serviceCard),
                  const SizedBox(width: KansoSpacing.s12),
                  Expanded(child: memoryCard),
                ],
              ),
            ),
          ),
          const SizedBox(height: KansoSpacing.s12),

          // Row 4: Live Connections Table + Strategy Groups / Quick Actions
          KansoEntranceTransition(
            index: 3,
            motionTier: state.settings.motionTier,
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Expanded(flex: 2, child: tableCard),
                const SizedBox(width: KansoSpacing.s12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: <Widget>[
                      groupCard,
                      const SizedBox(height: KansoSpacing.s12),
                      quickActionsCard,
                    ],
                  ),
                ),
              ],
            ),
          ),
        ] else ...<Widget>[
          heroCard,
          const SizedBox(height: KansoSpacing.s12),
          Row(
            children: <Widget>[
              Expanded(child: uploadCard),
              const SizedBox(width: KansoSpacing.s12),
              Expanded(child: downloadCard),
            ],
          ),
          const SizedBox(height: KansoSpacing.s12),
          outboundStrip,
          const SizedBox(height: KansoSpacing.s12),
          Row(
            children: <Widget>[
              Expanded(child: sysProxyCard),
              const SizedBox(width: KansoSpacing.s12),
              Expanded(child: tunCard),
            ],
          ),
          const SizedBox(height: KansoSpacing.s12),
          lanCard,
          const SizedBox(height: KansoSpacing.s12),
          profileCard,
          const SizedBox(height: KansoSpacing.s12),
          serviceCard,
          const SizedBox(height: KansoSpacing.s12),
          memoryCard,
          const SizedBox(height: KansoSpacing.s12),
          tableCard,
          const SizedBox(height: KansoSpacing.s12),
          groupCard,
          const SizedBox(height: KansoSpacing.s12),
          quickActionsCard,
        ],
      ],
    );
  }
}

class _HeroIpCard extends StatelessWidget {
  const _HeroIpCard({
    required this.state,
    required this.onToggle,
    required this.onRefreshIp,
    required this.onToggleMask,
  });

  final KansoAppState state;
  final VoidCallback onToggle;
  final VoidCallback onRefreshIp;
  final VoidCallback onToggleMask;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final ip = state.ipInfo;
    final rawPublic = ip?.publicIp;
    final shownIp = state.ipMasked
        ? KansoIpSnapshot.maskIp(rawPublic)
        : (rawPublic ?? '—');

    final (statusText, statusTone) = switch (state.connectionState) {
      KansoConnectionVisualState.disconnected => ('未运行', KansoStatusKind.neutral),
      KansoConnectionVisualState.connecting => ('连接中', KansoStatusKind.warn),
      KansoConnectionVisualState.connected => ('运行中', KansoStatusKind.good),
      KansoConnectionVisualState.error => ('异常', KansoStatusKind.error),
    };

    String uptimeLabel = '—';
    final since = state.connectedSince;
    if (since != null &&
        state.connectionState == KansoConnectionVisualState.connected) {
      final d = DateTime.now().difference(since);
      final hh = d.inHours.toString().padLeft(2, '0');
      final mm = (d.inMinutes % 60).toString().padLeft(2, '0');
      final ss = (d.inSeconds % 60).toString().padLeft(2, '0');
      uptimeLabel = '$hh:$mm:$ss';
    }

    return KansoSolidCard(
      padding: const EdgeInsets.all(KansoSpacing.s20),
      glowColor: state.connectionState == KansoConnectionVisualState.connected
          ? t.accent
          : (state.connectionState == KansoConnectionVisualState.error
              ? t.statusError
              : null),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.center,
        children: <Widget>[
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: <Widget>[
                Row(
                  children: <Widget>[
                    Icon(Icons.monitor_heart_outlined,
                        size: 15, color: t.textSecondary),
                    const SizedBox(width: 6),
                    Text(
                      '状态',
                      style: KansoTypography.bodySecondary(t.textSecondary)
                          .copyWith(fontSize: 12.5),
                    ),
                    const SizedBox(width: 8),
                    KansoRuleChip(label: statusText, tone: statusTone),
                    const SizedBox(width: 6),
                    InkWell(
                      onTap: onToggleMask,
                      borderRadius: BorderRadius.circular(6),
                      child: Padding(
                        padding: const EdgeInsets.all(2),
                        child: Icon(
                          state.ipMasked
                              ? Icons.visibility_off_outlined
                              : Icons.visibility_outlined,
                          size: 14,
                          color: t.textTertiary,
                        ),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: KansoSpacing.s16),
                Row(
                  children: <Widget>[
                    Container(
                      width: 44,
                      height: 44,
                      decoration: BoxDecoration(
                        color: t.accentSoft,
                        shape: BoxShape.circle,
                        border: Border.all(
                          color: t.accent.withValues(alpha: 0.30),
                          width: KansoRadii.hairlineWidth(context),
                        ),
                      ),
                      child: state.ipRefreshing
                          ? Padding(
                              padding: const EdgeInsets.all(12),
                              child: CircularProgressIndicator(
                                strokeWidth: 2,
                                color: t.accent,
                              ),
                            )
                          : Icon(Icons.public_rounded,
                              size: 22, color: t.accent),
                    ),
                    const SizedBox(width: 14),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          GestureDetector(
                            onTap: () {
                              if (rawPublic != null && !state.ipMasked) {
                                Clipboard.setData(
                                  ClipboardData(text: rawPublic),
                                );
                                KansoToast.show(
                                  context,
                                  message: '已复制出口 IP',
                                  tone: KansoStatusKind.good,
                                );
                              } else {
                                onRefreshIp();
                              }
                            },
                            child: Text(
                              shownIp,
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: KansoTypography.codeMono(t.textPrimary)
                                  .copyWith(
                                fontSize: 22,
                                fontWeight: FontWeight.w700,
                                letterSpacing: -0.4,
                              ),
                            ),
                          ),
                          const SizedBox(height: 4),
                          Wrap(
                            spacing: 6,
                            runSpacing: 4,
                            children: <Widget>[
                              KansoRuleChip(
                                label: ip?.locationLabel ?? '点击刷新获取归属地',
                              ),
                              if (ip?.error != null)
                                KansoRuleChip(
                                  label: ip!.error!,
                                  tone: KansoStatusKind.warn,
                                ),
                            ],
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: KansoSpacing.s16),
                Row(
                  children: <Widget>[
                    SizedBox(
                      width: 82,
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          Text(
                            '运行时长',
                            style: KansoTypography.bodySecondary(t.textTertiary)
                                .copyWith(fontSize: 11.5),
                          ),
                          const SizedBox(height: 2),
                          Text(
                            uptimeLabel,
                            style: KansoTypography.codeMono(t.textPrimary)
                                .copyWith(fontSize: 12.5),
                          ),
                        ],
                      ),
                    ),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          Text(
                            '组织',
                            style: KansoTypography.bodySecondary(t.textTertiary)
                                .copyWith(fontSize: 11.5),
                          ),
                          const SizedBox(height: 2),
                          Text(
                            ip?.isp ?? '—',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: KansoTypography.bodySecondary(t.textPrimary)
                                .copyWith(
                              fontSize: 12.5,
                              fontWeight: FontWeight.w500,
                            ),
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
              ],
            ),
          ),
          const SizedBox(width: KansoSpacing.s16),
          KansoPowerSwitch(
            state: state.connectionState,
            onToggle: onToggle,
            size: 76,
            motionTier: state.settings.motionTier,
          ),
        ],
      ),
    );
  }
}

class _SpeedMetricCard extends StatelessWidget {
  const _SpeedMetricCard({
    required this.label,
    required this.icon,
    required this.rateBps,
    required this.peakBps,
    required this.totalBytes,
    required this.samples,
    required this.tint,
  });

  final String label;
  final IconData icon;
  final int? rateBps;
  final int peakBps;
  final int totalBytes;
  final List<double> samples;
  final Color tint;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    return KansoSolidCard(
      padding: const EdgeInsets.all(KansoSpacing.s16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        mainAxisAlignment: MainAxisAlignment.spaceBetween,
        children: <Widget>[
          Row(
            children: <Widget>[
              Icon(icon, size: 15, color: tint),
              const SizedBox(width: 5),
              Text(
                label,
                style: KansoTypography.bodySecondary(t.textSecondary)
                    .copyWith(fontSize: 13, fontWeight: FontWeight.w500),
              ),
              const SizedBox(width: 6),
              Expanded(
                child: Text(
                  '峰值 ${formatKansoRate(peakBps)}',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  textAlign: TextAlign.right,
                  style: KansoTypography.codeMono(t.textTertiary)
                      .copyWith(fontSize: 11),
                ),
              ),
            ],
          ),
          const SizedBox(height: KansoSpacing.s12),
          Text(
            rateBps == null ? '—' : formatKansoRate(rateBps),
            style: KansoTypography.metricHero(t.textPrimary).copyWith(
              fontSize: 28,
              fontWeight: FontWeight.w600,
            ),
          ),
          const SizedBox(height: 4),
          Text(
            '累计 ${formatKansoBytes(totalBytes)}',
            style: KansoTypography.codeMono(t.textTertiary)
                .copyWith(fontSize: 11.5),
          ),
          const SizedBox(height: KansoSpacing.s12),
          KansoSparkline(
            samples: samples,
            width: double.infinity,
            height: 36,
            color: tint,
          ),
        ],
      ),
    );
  }
}

class _OutboundStripCard extends StatelessWidget {
  _OutboundStripCard({
    required this.state,
    required this.onModeChanged,
    required this.onSelectNode,
  });

  final KansoAppState state;
  final ValueChanged<KansoRunMode> onModeChanged;
  final ValueChanged<KansoProxyNode> onSelectNode;
  final GlobalKey _nodeAnchorKey = GlobalKey();

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    KansoProxyNode? active;
    for (final n in state.nodes) {
      if (n.displayName == state.activeNodeName) {
        active = n;
        break;
      }
    }
    active ??= state.nodes.isEmpty ? null : state.nodes.first;
    final detail = active != null
        ? '${active.protocol} · ${active.encryption.isNotEmpty ? active.encryption : active.security} · ${active.transport}'
        : '';
    final desc = active != null
        ? '${active.displayName}${detail.isNotEmpty ? ' ($detail)' : ''}'
        : '未选择配置，全部直连';
    return KansoSolidCard(
      padding: const EdgeInsets.symmetric(
        horizontal: KansoSpacing.s16,
        vertical: KansoSpacing.s12,
      ),
      child: Row(
        children: <Widget>[
          Icon(Icons.alt_route_rounded, size: 17, color: t.textSecondary),
          const SizedBox(width: 8),
          Text(
            '出站',
            style: KansoTypography.bodySecondary(t.textPrimary)
                .copyWith(fontWeight: FontWeight.w600),
          ),
          const SizedBox(width: 8),
          Expanded(
            child: InkWell(
              key: _nodeAnchorKey,
              borderRadius: BorderRadius.circular(8),
              onTap: state.nodes.isEmpty
                  ? null
                  : () => showKansoPopupMenu(
                        context: context,
                        anchorKey: _nodeAnchorKey,
                        actions: <KansoPopupAction>[
                          for (final n in state.nodes.take(16))
                            KansoPopupAction(
                              icon: n.displayName == active?.displayName
                                  ? Icons.check_circle_rounded
                                  : Icons.public_rounded,
                              label: n.displayName,
                              subtitle:
                                  '${n.protocol} · ${n.transport}${n.rttMs != null ? ' · ${n.rttMs} ms' : ''}',
                              onTap: () => onSelectNode(n),
                            ),
                        ],
                      ),
              child: Padding(
                padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 4),
                child: Row(
                  children: <Widget>[
                    Expanded(
                      child: Text(
                        desc,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: KansoTypography.bodySecondary(
                          active != null ? t.textPrimary : t.textTertiary,
                        ),
                      ),
                    ),
                    if (state.nodes.length > 1) ...<Widget>[
                      const SizedBox(width: 4),
                      Icon(
                        Icons.unfold_more_rounded,
                        size: 14,
                        color: t.textTertiary,
                      ),
                    ],
                  ],
                ),
              ),
            ),
          ),
          const SizedBox(width: 12),
          SizedBox(
            width: 192,
            child: KansoSegmentedPill<KansoRunMode>(
              items: const <KansoSegmentItem<KansoRunMode>>[
                KansoSegmentItem(value: KansoRunMode.rule, label: '分流'),
                KansoSegmentItem(value: KansoRunMode.global, label: '全局'),
                KansoSegmentItem(value: KansoRunMode.direct, label: '直连'),
              ],
              selected: state.runMode,
              onChanged: onModeChanged,
              motionTier: state.settings.motionTier,
              height: 32,
            ),
          ),
        ],
      ),
    );
  }
}

class _QuickSwitchCard extends StatelessWidget {
  const _QuickSwitchCard({
    required this.icon,
    required this.title,
    required this.subtitle,
    required this.value,
    required this.activeHighlight,
    required this.onChanged,
  });

  final IconData icon;
  final String title;
  final String subtitle;
  final bool value;
  final bool activeHighlight;
  final ValueChanged<bool> onChanged;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final badgeBg = value || activeHighlight ? t.accent : t.surfaceSubtle;
    final badgeFg = value || activeHighlight ? t.onAccent : t.textSecondary;
    return KansoSolidCard(
      padding: const EdgeInsets.symmetric(
        horizontal: KansoSpacing.s16,
        vertical: KansoSpacing.s12,
      ),
      child: Row(
        children: <Widget>[
          Container(
            width: 36,
            height: 36,
            decoration: BoxDecoration(
              color: badgeBg,
              borderRadius: BorderRadius.circular(11),
            ),
            child: Icon(icon, size: 18, color: badgeFg),
          ),
          const SizedBox(width: 12),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisAlignment: MainAxisAlignment.center,
              children: <Widget>[
                Text(
                  title,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: KansoTypography.bodyPrimary(t.textPrimary)
                      .copyWith(fontWeight: FontWeight.w600, fontSize: 13.5),
                ),
                Text(
                  subtitle,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: KansoTypography.codeMono(t.textTertiary)
                      .copyWith(fontSize: 11.5),
                ),
              ],
            ),
          ),
          Switch(value: value, onChanged: onChanged),
        ],
      ),
    );
  }
}

class _LanIpCard extends StatelessWidget {
  const _LanIpCard({
    required this.ipInfo,
    required this.masked,
    required this.allowLan,
    required this.onToggleLan,
    required this.onTap,
  });

  final KansoIpSnapshot? ipInfo;
  final bool masked;
  final bool allowLan;
  final ValueChanged<bool> onToggleLan;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final raw = ipInfo?.localIp;
    final shown = masked ? KansoIpSnapshot.maskIp(raw) : (raw ?? '—');
    return KansoSolidCard(
      padding: const EdgeInsets.all(KansoSpacing.s16),
      onTap: onTap,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        mainAxisAlignment: MainAxisAlignment.spaceBetween,
        children: <Widget>[
          Row(
            children: <Widget>[
              Icon(Icons.lan_outlined, size: 15, color: t.textSecondary),
              const SizedBox(width: 6),
              Text(
                '内网 IP',
                style: KansoTypography.bodySecondary(t.textSecondary)
                    .copyWith(fontSize: 12.5),
              ),
              const Spacer(),
              if (raw != null && !masked)
                InkWell(
                  borderRadius: BorderRadius.circular(6),
                  onTap: () {
                    Clipboard.setData(ClipboardData(text: raw));
                    KansoToast.show(
                      context,
                      message: '已复制内网 IP',
                      tone: KansoStatusKind.good,
                    );
                  },
                  child: Padding(
                    padding: const EdgeInsets.all(2),
                    child: Icon(Icons.copy_rounded,
                        size: 14, color: t.textTertiary),
                  ),
                ),
            ],
          ),
          const SizedBox(height: 8),
          Text(
            shown,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: KansoTypography.codeMono(t.textPrimary)
                .copyWith(fontSize: 18, fontWeight: FontWeight.w600),
          ),
          const SizedBox(height: 10),
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
            decoration: BoxDecoration(
              color: t.surfaceSubtle,
              borderRadius: BorderRadius.circular(KansoRadii.inner),
            ),
            child: Row(
              children: <Widget>[
                Icon(Icons.wifi_tethering_rounded,
                    size: 15, color: t.textSecondary),
                const SizedBox(width: 8),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        '局域网代理',
                        style: KansoTypography.bodySecondary(t.textPrimary)
                            .copyWith(fontSize: 12, fontWeight: FontWeight.w500),
                      ),
                      Text(
                        allowLan ? '已开启' : '已关闭',
                        style: KansoTypography.bodySecondary(t.textTertiary)
                            .copyWith(fontSize: 10.5),
                      ),
                    ],
                  ),
                ),
                Transform.scale(
                  scale: 0.82,
                  child: Switch(value: allowLan, onChanged: onToggleLan),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

class _ProfileCard extends StatelessWidget {
  const _ProfileCard({
    required this.nodeCount,
    required this.groupCount,
    required this.onTap,
  });

  final int nodeCount;
  final int groupCount;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    return KansoSolidCard(
      padding: const EdgeInsets.all(KansoSpacing.s16),
      onTap: onTap,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        mainAxisAlignment: MainAxisAlignment.spaceBetween,
        children: <Widget>[
          Row(
            children: <Widget>[
              Icon(Icons.description_outlined,
                  size: 15, color: t.textSecondary),
              const SizedBox(width: 6),
              Text(
                '配置',
                style: KansoTypography.bodySecondary(t.textSecondary)
                    .copyWith(fontSize: 12.5),
              ),
              const Spacer(),
              Icon(Icons.chevron_right_rounded,
                  size: 16, color: t.textTertiary),
            ],
          ),
          const SizedBox(height: 12),
          Text(
            nodeCount == 0 ? '添加配置' : '$nodeCount 个节点',
            style: KansoTypography.titleSection(t.textPrimary)
                .copyWith(fontSize: 18),
          ),
          const SizedBox(height: 4),
          Text(
            nodeCount == 0
                ? '支持 YAML / URI / 订阅链接'
                : '共 $groupCount 个策略分组',
            style: KansoTypography.bodySecondary(t.textTertiary)
                .copyWith(fontSize: 12),
          ),
        ],
      ),
    );
  }
}

class _ServiceStatusCard extends StatelessWidget {
  const _ServiceStatusCard({
    required this.probes,
    required this.onRetest,
  });

  final List<KansoServiceProbeResult> probes;
  final VoidCallback onRetest;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    return KansoSolidCard(
      padding: const EdgeInsets.all(KansoSpacing.s16),
      onTap: onRetest,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        mainAxisAlignment: MainAxisAlignment.spaceBetween,
        children: <Widget>[
          Row(
            children: <Widget>[
              Icon(Icons.track_changes_rounded,
                  size: 15, color: t.textSecondary),
              const SizedBox(width: 6),
              Text(
                '服务状态',
                style: KansoTypography.bodySecondary(t.textSecondary)
                    .copyWith(fontSize: 12.5),
              ),
              const Spacer(),
              Icon(Icons.chevron_right_rounded,
                  size: 16, color: t.textTertiary),
            ],
          ),
          const SizedBox(height: 10),
          for (var i = 0; i < probes.length; i++) ...<Widget>[
            _ProbeRow(probe: probes[i]),
            if (i < probes.length - 1) const SizedBox(height: 8),
          ],
        ],
      ),
    );
  }
}

class _ProbeRow extends StatelessWidget {
  const _ProbeRow({required this.probe});

  final KansoServiceProbeResult probe;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final tone = probe.checking
        ? KansoStatusKind.warn
        : (probe.failed
            ? KansoStatusKind.error
            : (probe.rttMs != null
                ? KansoStatusKind.good
                : KansoStatusKind.neutral));
    final text = probe.checking
        ? '检测中…'
        : (probe.failed
            ? '检测失败'
            : (probe.rttMs != null ? '${probe.rttMs} ms' : '点击检测'));
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
      decoration: BoxDecoration(
        color: t.surfaceSubtle,
        borderRadius: BorderRadius.circular(KansoRadii.inner),
      ),
      child: Row(
        children: <Widget>[
          KansoStatusDot(kind: tone),
          const SizedBox(width: 8),
          Text(
            probe.label,
            style: KansoTypography.bodyPrimary(t.textPrimary)
                .copyWith(fontWeight: FontWeight.w600, fontSize: 12),
          ),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              text,
              maxLines: 1,
              textAlign: TextAlign.right,
              overflow: TextOverflow.ellipsis,
              style: KansoTypography.codeMono(
                probe.failed ? t.statusError : t.textPrimary,
              ).copyWith(fontSize: 11.5),
            ),
          ),
        ],
      ),
    );
  }
}

class _MemoryCard extends StatelessWidget {
  const _MemoryCard({
    required this.appRssBytes,
    required this.kernelMemBytes,
    required this.activeConns,
    required this.savedEventCount,
    required this.onTap,
  });

  final int? appRssBytes;
  final int? kernelMemBytes;
  final int activeConns;
  final int savedEventCount;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final appB = appRssBytes ?? 0;
    final kernB = kernelMemBytes ?? 0;
    final total = (appB + kernB) > 0 ? appB + kernB : null;
    final appRatio =
        (total != null && total > 0) ? (appB / total).clamp(0.0, 1.0) : 0.0;

    return KansoSolidCard(
      padding: const EdgeInsets.all(KansoSpacing.s16),
      onTap: onTap,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        mainAxisAlignment: MainAxisAlignment.spaceBetween,
        children: <Widget>[
          Row(
            children: <Widget>[
              Icon(Icons.memory_rounded, size: 15, color: t.textSecondary),
              const SizedBox(width: 6),
              Text(
                '内存信息',
                style: KansoTypography.bodySecondary(t.textSecondary)
                    .copyWith(fontSize: 12.5),
              ),
              const Spacer(),
              Icon(Icons.chevron_right_rounded,
                  size: 16, color: t.textTertiary),
            ],
          ),
          const SizedBox(height: 10),
          Text(
            total == null ? '—' : formatKansoBytes(total),
            style: KansoTypography.metricHero(t.textPrimary)
                .copyWith(fontSize: 22, fontWeight: FontWeight.w600),
          ),
          const SizedBox(height: 12),
          ClipRRect(
            borderRadius: BorderRadius.circular(KansoRadii.pill),
            child: LinearProgressIndicator(
              minHeight: 5,
              value: appRatio,
              backgroundColor: t.surfaceSubtle,
              color: t.accent,
            ),
          ),
          const SizedBox(height: 8),
          Row(
            children: <Widget>[
              const KansoStatusDot(kind: KansoStatusKind.neutral),
              const SizedBox(width: 5),
              Expanded(
                child: Text(
                  '应用 ${formatKansoBytes(appRssBytes)}',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: KansoTypography.codeMono(t.textSecondary)
                      .copyWith(fontSize: 10.5),
                ),
              ),
              Text(
                kernelMemBytes != null
                    ? '内核 ${formatKansoBytes(kernelMemBytes)}'
                    : '活跃 $activeConns · 已存 $savedEventCount',
                style: KansoTypography.codeMono(t.textTertiary)
                    .copyWith(fontSize: 10.5),
              ),
            ],
          ),
        ],
      ),
    );
  }
}

class _LiveConnectionTableCard extends StatelessWidget {
  const _LiveConnectionTableCard({
    required this.tab,
    required this.onTabChanged,
    required this.activeConns,
    required this.activeConnList,
    required this.recentEvents,
    required this.dnsQueries,
    required this.onOpenAll,
  });

  final _LiveTableTab tab;
  final ValueChanged<_LiveTableTab> onTabChanged;
  final int activeConns;
  final List<KansoActiveConn> activeConnList;
  final List<KansoTimelineRow> recentEvents;
  final List<KansoDnsEvent> dnsQueries;
  final VoidCallback onOpenAll;

  void _openEventDetail(BuildContext context, KansoTimelineRow row) {
    final t = context.kanso;
    KansoInsetSheet.show<void>(
      context,
      title: row.targetDisplay,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Wrap(
            spacing: 8,
            runSpacing: 6,
            children: <Widget>[
              KansoRuleChip(
                label: row.action,
                tone: row.action == 'REJECT'
                    ? KansoStatusKind.error
                    : (row.action == 'DIRECT'
                        ? KansoStatusKind.good
                        : KansoStatusKind.neutral),
              ),
              KansoRuleChip(label: row.inboundProto),
              KansoRuleChip(label: 'gen ${row.compileGen}'),
              if (row.ruleId != null)
                KansoRuleChip(label: 'rule #${row.ruleId}'),
              KansoRuleChip(
                label: row.endReason,
                tone: row.endReason == 'normal'
                    ? KansoStatusKind.good
                    : KansoStatusKind.warn,
              ),
            ],
          ),
          const SizedBox(height: KansoSpacing.s12),
          Text(
            '出口：${row.outboundLabel}   ·   ↓ ${formatKansoBytes(row.bytesDown)}   ↑ ${formatKansoBytes(row.bytesUp)}',
            style: KansoTypography.codeMono(t.textSecondary)
                .copyWith(fontSize: 12),
          ),
          const SizedBox(height: KansoSpacing.s16),
          KansoTimelineWaterfall(stages: row.stages),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final activeRows = activeConnList.take(8).toList(growable: false);
    final recentRows = recentEvents.take(8).toList(growable: false);
    final dnsRows = dnsQueries.take(8).toList(growable: false);
    final isEmpty = switch (tab) {
      _LiveTableTab.active => activeRows.isEmpty,
      _LiveTableTab.recent => recentRows.isEmpty,
      _LiveTableTab.dns => dnsRows.isEmpty,
    };

    return KansoSolidCard(
      padding: const EdgeInsets.all(KansoSpacing.s16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Row(
            children: <Widget>[
              _TableTabPill(
                label: '$activeConns 实时连接',
                selected: tab == _LiveTableTab.active,
                onTap: () => onTabChanged(_LiveTableTab.active),
              ),
              const SizedBox(width: 6),
              _TableTabPill(
                label: '${recentEvents.length} 最近请求',
                selected: tab == _LiveTableTab.recent,
                onTap: () => onTabChanged(_LiveTableTab.recent),
              ),
              const SizedBox(width: 6),
              _TableTabPill(
                label: '${dnsQueries.length} DNS查询',
                selected: tab == _LiveTableTab.dns,
                onTap: () => onTabChanged(_LiveTableTab.dns),
              ),
              const Spacer(),
              TextButton(
                onPressed: onOpenAll,
                child: const Text('洞察'),
              ),
            ],
          ),
          const SizedBox(height: KansoSpacing.s12),
          // Table Headers
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 6),
            child: tab == _LiveTableTab.dns
                ? Row(
                    children: <Widget>[
                      Expanded(flex: 3, child: _th(t, '域名')),
                      SizedBox(width: 60, child: _th(t, '类型')),
                      Expanded(flex: 2, child: _th(t, '解析结果')),
                      SizedBox(width: 66, child: _th(t, '来源')),
                      SizedBox(width: 64, child: _th(t, '耗时', right: true)),
                    ],
                  )
                : Row(
                    children: <Widget>[
                      Expanded(flex: 3, child: _th(t, '目标')),
                      SizedBox(width: 82, child: _th(t, '协议')),
                      Expanded(flex: 2, child: _th(t, '出口')),
                      SizedBox(width: 72, child: _th(t, '下载', right: true)),
                      SizedBox(width: 72, child: _th(t, '上传', right: true)),
                    ],
                  ),
          ),
          Divider(height: 1, color: t.borderHairline),
          if (isEmpty)
            Padding(
              padding: const EdgeInsets.symmetric(vertical: 42),
              child: Center(
                child: Text(
                  tab == _LiveTableTab.active
                      ? (activeConns > 0 ? '连接正在握手中…' : '当前无活跃连接')
                      : '暂无数据',
                  style: KansoTypography.bodySecondary(t.textTertiary),
                ),
              ),
            )
          else if (tab == _LiveTableTab.active)
            for (var i = 0; i < activeRows.length; i++) ...<Widget>[
              Padding(
                padding:
                    const EdgeInsets.symmetric(horizontal: 6, vertical: 9),
                child: Row(
                  children: <Widget>[
                    Expanded(
                      flex: 3,
                      child: Row(
                        children: <Widget>[
                          KansoStatusDot(
                            kind: activeRows[i].action == 'DIRECT'
                                ? KansoStatusKind.good
                                : KansoStatusKind.neutral,
                          ),
                          const SizedBox(width: 6),
                          Expanded(
                            child: Text(
                              activeRows[i].targetDisplay,
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: KansoTypography.codeMono(t.textPrimary)
                                  .copyWith(fontSize: 12),
                            ),
                          ),
                        ],
                      ),
                    ),
                    SizedBox(
                      width: 82,
                      child: Text(
                        activeRows[i].inboundProto,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: KansoTypography.codeMono(t.textSecondary)
                            .copyWith(fontSize: 11),
                      ),
                    ),
                    Expanded(
                      flex: 2,
                      child: Text(
                        activeRows[i].outboundLabel,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: KansoTypography.bodySecondary(t.accent)
                            .copyWith(fontSize: 12),
                      ),
                    ),
                    SizedBox(
                      width: 72,
                      child: Text(
                        formatKansoBytes(activeRows[i].bytesDown),
                        textAlign: TextAlign.right,
                        style: KansoTypography.codeMono(t.textPrimary)
                            .copyWith(fontSize: 11.5),
                      ),
                    ),
                    SizedBox(
                      width: 72,
                      child: Text(
                        formatKansoBytes(activeRows[i].bytesUp),
                        textAlign: TextAlign.right,
                        style: KansoTypography.codeMono(t.textSecondary)
                            .copyWith(fontSize: 11.5),
                      ),
                    ),
                  ],
                ),
              ),
              if (i < activeRows.length - 1)
                Divider(height: 1, color: t.borderHairline),
            ]
          else if (tab == _LiveTableTab.dns)
            for (var i = 0; i < dnsRows.length; i++) ...<Widget>[
              Padding(
                padding:
                    const EdgeInsets.symmetric(horizontal: 6, vertical: 9),
                child: Row(
                  children: <Widget>[
                    Expanded(
                      flex: 3,
                      child: Text(
                        dnsRows[i].domain,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: KansoTypography.codeMono(t.textPrimary)
                            .copyWith(fontSize: 12),
                      ),
                    ),
                    SizedBox(
                      width: 60,
                      child: Text(
                        dnsRows[i].qtype,
                        style: KansoTypography.codeMono(t.textTertiary)
                            .copyWith(fontSize: 11),
                      ),
                    ),
                    Expanded(
                      flex: 2,
                      child: Text(
                        dnsRows[i].resultSummary,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: KansoTypography.codeMono(
                          dnsRows[i].failed ? t.statusError : t.textSecondary,
                        ).copyWith(fontSize: 11.5),
                      ),
                    ),
                    SizedBox(
                      width: 66,
                      child: Text(
                        dnsRows[i].cacheHit ? '缓存' : '上游',
                        style: KansoTypography.bodySecondary(
                          dnsRows[i].cacheHit ? t.statusGood : t.textTertiary,
                        ).copyWith(fontSize: 11.5),
                      ),
                    ),
                    SizedBox(
                      width: 64,
                      child: Text(
                        dnsRows[i].latencyUs >= 1000
                            ? '${(dnsRows[i].latencyUs / 1000).toStringAsFixed(1)} ms'
                            : '${dnsRows[i].latencyUs} µs',
                        textAlign: TextAlign.right,
                        style: KansoTypography.codeMono(t.textSecondary)
                            .copyWith(fontSize: 11.5),
                      ),
                    ),
                  ],
                ),
              ),
              if (i < dnsRows.length - 1)
                Divider(height: 1, color: t.borderHairline),
            ]
          else
            for (var i = 0; i < recentRows.length; i++) ...<Widget>[
              InkWell(
                onTap: () => _openEventDetail(context, recentRows[i]),
                borderRadius: BorderRadius.circular(8),
                child: Padding(
                  padding:
                      const EdgeInsets.symmetric(horizontal: 6, vertical: 9),
                  child: Row(
                    children: <Widget>[
                      Expanded(
                        flex: 3,
                        child: Text(
                          recentRows[i].targetDisplay,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: KansoTypography.codeMono(t.textPrimary)
                              .copyWith(fontSize: 12),
                        ),
                      ),
                      SizedBox(
                        width: 82,
                        child: Text(
                          recentRows[i].inboundProto,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: KansoTypography.codeMono(t.textSecondary)
                              .copyWith(fontSize: 11),
                        ),
                      ),
                      Expanded(
                        flex: 2,
                        child: Text(
                          recentRows[i].outboundLabel,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: KansoTypography.bodySecondary(
                            recentRows[i].endReason == 'normal'
                                ? t.accent
                                : t.statusWarn,
                          ).copyWith(fontSize: 12),
                        ),
                      ),
                      SizedBox(
                        width: 72,
                        child: Text(
                          formatKansoBytes(recentRows[i].bytesDown),
                          textAlign: TextAlign.right,
                          style: KansoTypography.codeMono(t.textSecondary)
                              .copyWith(fontSize: 11.5),
                        ),
                      ),
                      SizedBox(
                        width: 72,
                        child: Text(
                          formatKansoBytes(recentRows[i].bytesUp),
                          textAlign: TextAlign.right,
                          style: KansoTypography.codeMono(t.textSecondary)
                              .copyWith(fontSize: 11.5),
                        ),
                      ),
                    ],
                  ),
                ),
              ),
              if (i < recentRows.length - 1)
                Divider(height: 1, color: t.borderHairline),
            ],
        ],
      ),
    );
  }

  Widget _th(KansoThemeTokens t, String label, {bool right = false}) {
    return Text(
      label,
      textAlign: right ? TextAlign.right : TextAlign.left,
      style: KansoTypography.bodySecondary(t.textTertiary)
          .copyWith(fontSize: 11.5, fontWeight: FontWeight.w500),
    );
  }
}

class _TableTabPill extends StatelessWidget {
  const _TableTabPill({
    required this.label,
    required this.selected,
    required this.onTap,
  });

  final String label;
  final bool selected;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    return Material(
      color: selected ? t.accent : t.surfaceSubtle,
      borderRadius: BorderRadius.circular(KansoRadii.pill),
      child: InkWell(
        borderRadius: BorderRadius.circular(KansoRadii.pill),
        onTap: onTap,
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 11, vertical: 5),
          child: Text(
            label,
            style: KansoTypography.bodySecondary(
              selected ? t.onAccent : t.textSecondary,
            ).copyWith(fontSize: 12, fontWeight: FontWeight.w600),
          ),
        ),
      ),
    );
  }
}

class _StrategyGroupsCard extends StatelessWidget {
  const _StrategyGroupsCard({
    required this.groups,
    required this.onOpenNodes,
  });

  final List<KansoProxyGroup> groups;
  final VoidCallback onOpenNodes;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    return KansoSolidCard(
      padding: const EdgeInsets.all(KansoSpacing.s16),
      onTap: groups.isEmpty ? onOpenNodes : null,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Row(
            children: <Widget>[
              Icon(Icons.device_hub_rounded, size: 15, color: t.textSecondary),
              const SizedBox(width: 6),
              Text(
                '策略组',
                style: KansoTypography.bodySecondary(t.textSecondary)
                    .copyWith(fontSize: 12.5),
              ),
              const Spacer(),
              Icon(Icons.chevron_right_rounded,
                  size: 16, color: t.textTertiary),
            ],
          ),
          if (groups.isEmpty)
            Padding(
              padding: const EdgeInsets.symmetric(vertical: 42),
              child: Column(
                children: <Widget>[
                  Container(
                    width: 44,
                    height: 44,
                    decoration: BoxDecoration(
                      color: t.surfaceSubtle,
                      shape: BoxShape.circle,
                    ),
                    child: Icon(Icons.device_hub_rounded,
                        size: 20, color: t.textTertiary),
                  ),
                  const SizedBox(height: 10),
                  Text(
                    '暂无策略组',
                    style: KansoTypography.bodyPrimary(t.textSecondary)
                        .copyWith(fontWeight: FontWeight.w600),
                  ),
                ],
              ),
            )
          else ...<Widget>[
            const SizedBox(height: 10),
            for (final g in groups.take(5))
              Padding(
                padding: const EdgeInsets.symmetric(vertical: 6),
                child: Row(
                  children: <Widget>[
                    Expanded(
                      child: Text(
                        g.name,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: KansoTypography.bodyPrimary(t.textPrimary)
                            .copyWith(fontSize: 13),
                      ),
                    ),
                    KansoRuleChip(
                      label: g.selectedMember ?? '${g.memberCount} 项',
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

class _QuickActionsCard extends StatelessWidget {
  const _QuickActionsCard({
    required this.testing,
    required this.reloading,
    required this.onProbeAll,
    required this.onHotReload,
    required this.onOpenEnv,
    required this.onOpenRanking,
  });

  final bool testing;
  final bool reloading;
  final VoidCallback onProbeAll;
  final VoidCallback onHotReload;
  final VoidCallback onOpenEnv;
  final VoidCallback onOpenRanking;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    return KansoSolidCard(
      padding: const EdgeInsets.all(KansoSpacing.s16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Row(
            children: <Widget>[
              Icon(Icons.bolt_rounded, size: 15, color: t.accent),
              const SizedBox(width: 6),
              Text(
                '快捷操作',
                style: KansoTypography.bodySecondary(t.textSecondary)
                    .copyWith(fontSize: 12.5),
              ),
            ],
          ),
          const SizedBox(height: KansoSpacing.s12),
          Row(
            children: <Widget>[
              Expanded(
                child: _QuickActionTile(
                  icon: Icons.network_ping_rounded,
                  label: testing ? '测速中…' : '并发测延迟',
                  onTap: testing ? null : onProbeAll,
                ),
              ),
              const SizedBox(width: KansoSpacing.s8),
              Expanded(
                child: _QuickActionTile(
                  icon: Icons.sync_rounded,
                  label: reloading ? '重载中…' : '无感热重载',
                  onTap: reloading ? null : onHotReload,
                ),
              ),
            ],
          ),
          const SizedBox(height: KansoSpacing.s8),
          Row(
            children: <Widget>[
              Expanded(
                child: _QuickActionTile(
                  icon: Icons.terminal_rounded,
                  label: '终端变量',
                  onTap: onOpenEnv,
                ),
              ),
              const SizedBox(width: KansoSpacing.s8),
              Expanded(
                child: _QuickActionTile(
                  icon: Icons.bar_chart_rounded,
                  label: '流量排行',
                  onTap: onOpenRanking,
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }
}

class _QuickActionTile extends StatelessWidget {
  const _QuickActionTile({
    required this.icon,
    required this.label,
    required this.onTap,
  });

  final IconData icon;
  final String label;
  final VoidCallback? onTap;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    return Material(
      color: t.surfaceSubtle,
      borderRadius: BorderRadius.circular(KansoRadii.inner),
      child: InkWell(
        borderRadius: BorderRadius.circular(KansoRadii.inner),
        onTap: onTap,
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 10),
          child: Row(
            children: <Widget>[
              Icon(icon, size: 15, color: t.accent),
              const SizedBox(width: 6),
              Expanded(
                child: Text(
                  label,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: KansoTypography.bodySecondary(t.textPrimary)
                      .copyWith(fontSize: 12, fontWeight: FontWeight.w500),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _MemoryInspectorSheet extends ConsumerWidget {
  const _MemoryInspectorSheet({
    required this.onRefresh,
    required this.onHotReload,
    required this.onClearHistory,
  });

  final VoidCallback onRefresh;
  final VoidCallback onHotReload;
  final VoidCallback onClearHistory;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final t = context.kanso;
    final st = ref.watch(kansoAppProvider);
    final running = st.connectionState == KansoConnectionVisualState.connected;

    Widget kv(String k, String v, {Color? valueColor}) => Padding(
          padding: const EdgeInsets.symmetric(vertical: 5),
          child: Row(
            children: <Widget>[
              Text(
                k,
                style: KansoTypography.bodySecondary(t.textSecondary)
                    .copyWith(fontSize: 12.5),
              ),
              const Spacer(),
              Text(
                v,
                style: KansoTypography.codeMono(valueColor ?? t.textPrimary)
                    .copyWith(fontSize: 12),
              ),
            ],
          ),
        );

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        KansoSolidCard(
          subtle: true,
          padding: const EdgeInsets.all(KansoSpacing.s16),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              Text(
                '进程与内核状态',
                style: KansoTypography.bodySecondary(t.textPrimary)
                    .copyWith(fontWeight: FontWeight.w600),
              ),
              const SizedBox(height: 8),
              kv('应用内存 (RSS)', formatKansoBytes(st.appRssBytes)),
              kv('内核上报内存', formatKansoBytes(st.memBytes)),
              kv(
                '运行状态',
                running ? '运行中 (gen ${st.activeGen})' : '未启动',
                valueColor: running ? t.statusGood : t.textTertiary,
              ),
              kv('活跃连接 / 规则数', '${st.activeConns} / ${st.ruleCount}'),
              kv(
                'Tokio 工作线程',
                st.kernelWorkers > 0 ? '${st.kernelWorkers}' : '—',
              ),
              kv(
                'X-Ray 溢出丢弃',
                '${st.droppedEvents}',
                valueColor: st.droppedEvents > 0 ? t.statusWarn : t.statusGood,
              ),
            ],
          ),
        ),
        const SizedBox(height: KansoSpacing.s12),
        KansoSolidCard(
          subtle: true,
          padding: const EdgeInsets.all(KansoSpacing.s16),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              Text(
                '内核配额与本地存储',
                style: KansoTypography.bodySecondary(t.textPrimary)
                    .copyWith(fontWeight: FontWeight.w600),
              ),
              const SizedBox(height: 8),
              kv(
                '最大并发连接',
                st.kernelMaxActiveConns > 0
                    ? '${st.kernelMaxActiveConns}'
                    : '启动后读取',
              ),
              kv(
                '单向转发缓冲',
                st.kernelRelayBufBytes > 0
                    ? formatKansoBytes(st.kernelRelayBufBytes)
                    : '启动后读取',
              ),
              kv(
                'DNS 缓存 / X-Ray 环',
                (st.kernelDnsCacheCap > 0 && st.kernelXrayRingCap > 0)
                    ? '${st.kernelDnsCacheCap} / ${st.kernelXrayRingCap}'
                    : '启动后读取',
              ),
              kv('本地状态文件', formatKansoBytes(st.localStoreBytes)),
              kv(
                '已持久化记录',
                '${st.timelineEvents.length} 请求 · ${st.dnsQueries.length} DNS · ${st.hourlyBuckets.length} 时段',
              ),
            ],
          ),
        ),
        const SizedBox(height: KansoSpacing.s16),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: <Widget>[
            FilledButton.icon(
              onPressed: onRefresh,
              icon: const Icon(Icons.refresh_rounded, size: 16),
              label: const Text('刷新快照'),
            ),
            OutlinedButton.icon(
              onPressed: running ? onHotReload : null,
              icon: const Icon(Icons.sync_rounded, size: 16),
              label: const Text('无感热重载'),
            ),
            OutlinedButton.icon(
              onPressed: onClearHistory,
              icon: const Icon(Icons.delete_outline_rounded, size: 16),
              label: const Text('清空历史'),
            ),
          ],
        ),
      ],
    );
  }
}

class _LanEnvSheet extends StatelessWidget {
  const _LanEnvSheet({
    required this.httpPort,
    required this.socksPort,
    required this.lanIp,
    required this.allowLan,
    required this.onToggleLan,
  });

  final int httpPort;
  final int socksPort;
  final String? lanIp;
  final bool allowLan;
  final ValueChanged<bool> onToggleLan;

  Widget _cmdBox(
    BuildContext context,
    String title,
    String cmd,
  ) {
    final t = context.kanso;
    return KansoSolidCard(
      subtle: true,
      padding: const EdgeInsets.all(KansoSpacing.s12),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Row(
            children: <Widget>[
              Text(
                title,
                style: KansoTypography.bodySecondary(t.textPrimary)
                    .copyWith(fontWeight: FontWeight.w600, fontSize: 12),
              ),
              const Spacer(),
              TextButton.icon(
                style: TextButton.styleFrom(
                  visualDensity: VisualDensity.compact,
                ),
                onPressed: () {
                  Clipboard.setData(ClipboardData(text: cmd));
                  KansoToast.show(
                    context,
                    message: '已复制 $title 代理变量',
                    tone: KansoStatusKind.good,
                  );
                },
                icon: const Icon(Icons.copy_rounded, size: 14),
                label: const Text('复制'),
              ),
            ],
          ),
          SelectableText(
            cmd,
            style: KansoTypography.codeMono(t.textSecondary)
                .copyWith(fontSize: 11.5),
          ),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final host = allowLan && lanIp != null ? lanIp! : '127.0.0.1';
    final psCmd =
        '\$env:HTTP_PROXY="http://$host:$httpPort"; \$env:HTTPS_PROXY="http://$host:$httpPort"; \$env:ALL_PROXY="socks5://$host:$socksPort"';
    final cmdCmd =
        'set HTTP_PROXY=http://$host:$httpPort && set HTTPS_PROXY=http://$host:$httpPort';
    final shCmd =
        'export http_proxy=http://$host:$httpPort https_proxy=http://$host:$httpPort all_proxy=socks5://$host:$socksPort';

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        KansoSolidCard(
          subtle: true,
          padding: const EdgeInsets.symmetric(
            horizontal: KansoSpacing.s16,
            vertical: KansoSpacing.s12,
          ),
          child: Row(
            children: <Widget>[
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      '允许局域网接入',
                      style: KansoTypography.bodyPrimary(t.textPrimary)
                          .copyWith(fontWeight: FontWeight.w600, fontSize: 13.5),
                    ),
                    Text(
                      'HTTP $host:$httpPort · SOCKS5 $host:$socksPort',
                      style: KansoTypography.codeMono(t.textTertiary)
                          .copyWith(fontSize: 11.5),
                    ),
                  ],
                ),
              ),
              Switch(value: allowLan, onChanged: onToggleLan),
            ],
          ),
        ),
        const SizedBox(height: KansoSpacing.s12),
        _cmdBox(context, 'PowerShell', psCmd),
        const SizedBox(height: KansoSpacing.s8),
        _cmdBox(context, 'CMD', cmdCmd),
        const SizedBox(height: KansoSpacing.s8),
        _cmdBox(context, 'bash / zsh', shCmd),
      ],
    );
  }
}
