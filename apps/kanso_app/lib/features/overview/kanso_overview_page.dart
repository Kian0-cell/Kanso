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
import 'widgets/kanso_traffic_ring_card.dart';
import 'widgets/kanso_workbench_trend_card.dart';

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
    this.onOpenGroups,
    this.onOpenCommandPalette,
  });

  final VoidCallback onOpenTrafficRanking;
  final VoidCallback onOpenTimeline;
  final VoidCallback onOpenNodes;
  final VoidCallback? onOpenGroups;
  final VoidCallback? onOpenCommandPalette;

  @override
  ConsumerState<KansoOverviewPage> createState() => _KansoOverviewPageState();
}

class _KansoOverviewPageState extends ConsumerState<KansoOverviewPage> {
  _LiveTableTab _tableTab = _LiveTableTab.active;
  Timer? _tickTimer;
  final GlobalKey _memoryCardKey = GlobalKey();
  final GlobalKey _lanCardKey = GlobalKey();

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
    showKansoSideDrawer<void>(
      context: context,
      width: 392,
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
    showKansoAnchoredPopover<void>(
      context: context,
      anchorKey: _lanCardKey,
      width: 420,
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
    final isWide = MediaQuery.sizeOf(context).width >= 960;
    final isIos = !kIsWeb && Platform.isIOS;
    final showMemCapsule = isIos &&
        state.memBytes != null &&
        state.memBytes! >= 36 * 1024 * 1024;

    final heroCard = _HeroIpCard(
      state: state,
      onToggle: notifier.toggleConnection,
      onRefreshIp: notifier.refreshIpInfo,
      onToggleMask: notifier.toggleIpMask,
      onProbeLatency: () {
        final active = notifier.activeNode;
        if (active != null && active.nodeJson.isNotEmpty) {
          unawaited(notifier.probeNode(active, measureSpeed: false));
        }
        unawaited(notifier.probeServices());
      },
    );
    // Resolve real-time 1-second measured TCP latency for the Speed Card TCP RTT strip
    // (mirrors the Hero Card's China/Direct vs Overseas proxy logic; Global mode NEVER
    // falls back to a stale pre-connect China IP).
    final isConnectedNow =
        state.connectionState == KansoConnectionVisualState.connected;
    final isDirectOrChina = !isConnectedNow ||
        state.runMode == KansoRunMode.direct ||
        (state.runMode != KansoRunMode.global &&
            KansoTelemetryService.isChinaIp(state.ipInfo));
    int? measuredTcpRtt = state.liveTcpRttMs ??
        (isDirectOrChina ? null : state.activeNodeRttMs);
    var measuredTcpErr = state.liveTcpRttFailed && measuredTcpRtt == null;
    if (measuredTcpRtt == null && !measuredTcpErr) {
      final okProbes = state.serviceProbes
          .where((p) => !p.failed && !p.checking && p.rttMs != null)
          .map((p) => p.rttMs!)
          .toList()
        ..sort();
      if (okProbes.isNotEmpty) {
        measuredTcpRtt = okProbes.first;
      } else if (state.serviceProbes.isNotEmpty &&
          state.serviceProbes.every((p) => p.failed && !p.checking)) {
        measuredTcpErr = true;
      }
    }

    final uploadCard = _SpeedMetricCard(
      label: '上传',
      icon: Icons.north_rounded,
      rateBps: state.upBps,
      peakBps: state.peakUpBps,
      totalBytes: state.totalUpBytes,
      samples: state.speedHistoryUp,
      tint: t.chartUpload,
      fillHeight: isWide,
      footerIcon: Icons.hub_outlined,
      footerTitle: '活跃并发流',
      footerValue: '${state.activeConns} 条',
      footerSub: state.tunActive ? 'Wintun 8MB' : 'Mixed 8MB',
    );
    final downloadCard = _SpeedMetricCard(
      label: '下载',
      icon: Icons.south_rounded,
      rateBps: state.downBps,
      peakBps: state.peakDownBps,
      totalBytes: state.totalDownBytes,
      samples: state.speedHistoryDown,
      tint: t.chartDownload,
      fillHeight: isWide,
      footerIcon: Icons.speed_rounded,
      footerTitle: '实时 TCP 延迟',
      footerValue: measuredTcpRtt != null && !measuredTcpErr
          ? '$measuredTcpRtt ms'
          : (measuredTcpErr ? '超时' : '测延迟'),
      footerQualityRtt: measuredTcpRtt,
      footerQualityErr: measuredTcpErr,
      onFooterTap: () {
        unawaited(notifier.probeLiveTcpLatency());
        final active = notifier.activeNode;
        if (active != null && active.nodeJson.isNotEmpty) {
          unawaited(notifier.probeNode(active, measureSpeed: false));
        }
        unawaited(notifier.probeServices());
      },
    );

    final outboundStrip = _OutboundStripCard(
      state: state,
      onModeChanged: (m) => unawaited(notifier.setRunMode(m)),
      onSelectNode: (node) => unawaited(notifier.selectActiveNode(node)),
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
      subtitle: state.tunActive
          ? 'Wintun 已接管'
          : (state.isAdmin ? '管理员就绪' : '需管理员重启'),
      value: state.tunActive || state.settings.useTunMode,
      activeHighlight: state.tunActive,
      onChanged: (v) async {
        if (v && !state.isAdmin && !kIsWeb && Platform.isWindows) {
          KansoToast.show(
            context,
            message: '正在申请管理员权限并自动重启以开启虚拟网卡...',
            tone: KansoStatusKind.neutral,
          );
        }
        final err = await notifier.toggleTunMode(v);
        if (!context.mounted) return;
        KansoToast.show(
          context,
          message: err ??
              (v ? '已开启 Wintun 虚拟网卡（全局接管生效）' : '已关闭虚拟网卡并恢复系统路由'),
          tone: err != null
              ? KansoStatusKind.error
              : (v ? KansoStatusKind.good : KansoStatusKind.neutral),
        );
      },
    );

    final lanCard = KeyedSubtree(
      key: _lanCardKey,
      child: _LanIpCard(
        ipInfo: state.ipInfo,
        masked: state.ipMasked,
        allowLan: state.settings.allowLan,
        onToggleLan: notifier.toggleLanProxy,
        onTap: _openLanEnvSheet,
      ),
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
    final memoryCard = KeyedSubtree(
      key: _memoryCardKey,
      child: _MemoryCard(
        appRssBytes: state.appRssBytes,
        kernelMemBytes: state.memBytes,
        activeConns: state.activeConns,
        savedEventCount: state.timelineEvents.length,
        onTap: _openMemoryInspector,
      ),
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
      onOpenNodes: widget.onOpenGroups ?? widget.onOpenNodes,
    );
    final trafficRingCard = KansoTrafficRingCard(
      state: state,
      onOpenRanking: widget.onOpenTrafficRanking,
    );
    final trendCard = KansoWorkbenchTrendCard(
      state: state,
      onOpenInsights: widget.onOpenTrafficRanking,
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
      padding: EdgeInsets.fromLTRB(
        isWide ? KansoSpacing.s24 : KansoSpacing.s16,
        KansoSpacing.s8,
        isWide ? KansoSpacing.s24 : KansoSpacing.s16,
        96,
      ),
      children: <Widget>[
        // BoardUI Studio Header with live Xo Kernel heartbeat pill + ⌘K trigger
        Row(
          children: <Widget>[
            Text(
              '总览',
              style: KansoTypography.titlePage(t.textPrimary)
                  .copyWith(fontSize: 22, fontWeight: FontWeight.w700),
            ),
            if (isWide) ...<Widget>[
              const SizedBox(width: 10),
              KansoShimmerBadge(
                label: state.connectionState ==
                        KansoConnectionVisualState.connected
                    ? 'XO LIVE · gen ${state.activeGen}'
                    : (state.connectionState ==
                            KansoConnectionVisualState.connecting
                        ? 'XO CONNECTING'
                        : 'XO STANDBY'),
                color: state.connectionState ==
                        KansoConnectionVisualState.connected
                    ? t.statusGood
                    : (state.connectionState ==
                            KansoConnectionVisualState.connecting
                        ? t.statusWarn
                        : t.textTertiary),
                active: state.connectionState ==
                    KansoConnectionVisualState.connected,
                motionTier: state.settings.motionTier,
                leading: KansoPulseDot(
                  size: 5.5,
                  active: state.connectionState ==
                          KansoConnectionVisualState.connected ||
                      state.connectionState ==
                          KansoConnectionVisualState.connecting,
                  color: state.connectionState ==
                          KansoConnectionVisualState.connected
                      ? t.statusGood
                      : (state.connectionState ==
                              KansoConnectionVisualState.connecting
                          ? t.statusWarn
                          : t.textTertiary),
                  motionTier: state.settings.motionTier,
                ),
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
            if (isWide && widget.onOpenCommandPalette != null) ...<Widget>[
              KansoAnimatedPress(
                onTap: widget.onOpenCommandPalette,
                child: Container(
                  height: 32,
                  padding: const EdgeInsets.symmetric(horizontal: 10),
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
                      Icon(Icons.search_rounded, size: 14, color: t.accent),
                      const SizedBox(width: 5),
                      Text(
                        '指令',
                        style: KansoTypography.bodySecondary(t.textSecondary)
                            .copyWith(fontSize: 11.5),
                      ),
                      const SizedBox(width: 6),
                      Text(
                        'Ctrl+K',
                        style: KansoTypography.codeMono(t.textTertiary)
                            .copyWith(fontSize: 10),
                      ),
                    ],
                  ),
                ),
              ),
              const SizedBox(width: 8),
            ],
            _DockIconButton(
              icon: state.testingNodeHashes.isNotEmpty
                  ? Icons.hourglass_top_rounded
                  : Icons.speed_rounded,
              tooltip: '并发测延迟',
              onTap: () async {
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
            ),
            const SizedBox(width: 8),
            _DockIconButton(
              icon: Icons.terminal_rounded,
              tooltip: '终端代理变量',
              onTap: _openLanEnvSheet,
            ),
            const SizedBox(width: 8),
            _DockIconButton(
              icon: Icons.refresh_rounded,
              tooltip: '刷新出口 IP、内存与服务连通性',
              onTap: _refreshAll,
            ),
            const SizedBox(width: 8),
            Tooltip(
              message: '节点与订阅管理',
              child: KansoAnimatedPress(
                onTap: widget.onOpenNodes,
                child: Container(
                  width: 36,
                  height: 36,
                  decoration: BoxDecoration(
                    color: t.accent,
                    shape: BoxShape.circle,
                  ),
                  child: Icon(Icons.add_rounded, size: 19, color: t.onAccent),
                ),
              ),
            ),
          ],
        ),
        const SizedBox(height: KansoSpacing.s16),

        if (state.lastBannerMessage != null) ...<Widget>[
          KansoInlineBanner(
            message: state.lastBannerMessage!,
            tone: state.connectionState == KansoConnectionVisualState.error
                ? KansoStatusKind.error
                : KansoStatusKind.warn,
            onDismiss: notifier.dismissBanner,
          ),
          const SizedBox(height: KansoSpacing.s12),
        ],

        if (isWide) ...<Widget>[
          // Band 1: Balanced 3-Card Hero Band (Exit IP + Upload + Download)
          KansoEntranceTransition(
            index: 0,
            motionTier: state.settings.motionTier,
            child: IntrinsicHeight(
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: <Widget>[
                  Expanded(flex: 2, child: heroCard),
                  const SizedBox(width: 14),
                  Expanded(child: uploadCard),
                  const SizedBox(width: 14),
                  Expanded(child: downloadCard),
                ],
              ),
            ),
          ),
          const SizedBox(height: 14),

          // Band 2: Plush Pill Control Strip (Outbound/Mode + SysProxy + TUN)
          KansoEntranceTransition(
            index: 1,
            motionTier: state.settings.motionTier,
            child: IntrinsicHeight(
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: <Widget>[
                  Expanded(flex: 2, child: outboundStrip),
                  const SizedBox(width: 14),
                  Expanded(child: sysProxyCard),
                  const SizedBox(width: 14),
                  Expanded(child: tunCard),
                ],
              ),
            ),
          ),
          const SizedBox(height: 14),

          // Band 3: 4 Equal Tonal Sub-Container Utility Cards
          KansoEntranceTransition(
            index: 2,
            motionTier: state.settings.motionTier,
            child: IntrinsicHeight(
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: <Widget>[
                  Expanded(child: lanCard),
                  const SizedBox(width: 14),
                  Expanded(child: profileCard),
                  const SizedBox(width: 14),
                  Expanded(child: serviceCard),
                  const SizedBox(width: 14),
                  Expanded(child: memoryCard),
                ],
              ),
            ),
          ),
          const SizedBox(height: 14),

          // Band 4: Equal-Height 2 : 1 Live Monitor & Traffic Ring / Groups Band
          KansoEntranceTransition(
            index: 3,
            motionTier: state.settings.motionTier,
            child: IntrinsicHeight(
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: <Widget>[
                  Expanded(flex: 2, child: tableCard),
                  const SizedBox(width: 14),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: <Widget>[
                        trafficRingCard,
                        const SizedBox(height: 14),
                        Expanded(child: groupCard),
                      ],
                    ),
                  ),
                ],
              ),
            ),
          ),
          const SizedBox(height: 14),

          // Band 5: Website Workbench EvilCharts Hatched Bar / Live Spline Trend Card
          KansoEntranceTransition(
            index: 4,
            motionTier: state.settings.motionTier,
            child: trendCard,
          ),
        ] else ...<Widget>[
          KansoEntranceTransition(
            index: 0,
            motionTier: state.settings.motionTier,
            child: heroCard,
          ),
          const SizedBox(height: KansoSpacing.s12),
          KansoEntranceTransition(
            index: 1,
            motionTier: state.settings.motionTier,
            child: Row(
              children: <Widget>[
                Expanded(child: uploadCard),
                const SizedBox(width: KansoSpacing.s12),
                Expanded(child: downloadCard),
              ],
            ),
          ),
          const SizedBox(height: KansoSpacing.s12),
          KansoEntranceTransition(
            index: 2,
            motionTier: state.settings.motionTier,
            child: outboundStrip,
          ),
          const SizedBox(height: KansoSpacing.s12),
          KansoEntranceTransition(
            index: 3,
            motionTier: state.settings.motionTier,
            child: sysProxyCard,
          ),
          const SizedBox(height: KansoSpacing.s12),
          KansoEntranceTransition(
            index: 4,
            motionTier: state.settings.motionTier,
            child: tunCard,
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
          trafficRingCard,
          const SizedBox(height: KansoSpacing.s12),
          trendCard,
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

class _HeroIpCard extends StatefulWidget {
  const _HeroIpCard({
    required this.state,
    required this.onToggle,
    required this.onRefreshIp,
    required this.onToggleMask,
    required this.onProbeLatency,
  });

  final KansoAppState state;
  final VoidCallback onToggle;
  final VoidCallback onRefreshIp;
  final VoidCallback onToggleMask;
  final VoidCallback onProbeLatency;

  @override
  State<_HeroIpCard> createState() => _HeroIpCardState();
}

class _HeroIpCardState extends State<_HeroIpCard> {
  bool _copied = false;

  Future<void> _copyIp(String ip) async {
    await Clipboard.setData(ClipboardData(text: ip));
    if (!mounted) return;
    setState(() => _copied = true);
    KansoToast.show(
      context,
      message: '已复制出口 IP',
      tone: KansoStatusKind.good,
    );
    Future<void>.delayed(const Duration(milliseconds: 1200), () {
      if (mounted) setState(() => _copied = false);
    });
  }

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final state = widget.state;
    final ip = state.ipInfo;
    final rawPublic = ip?.publicIp;
    final shownIp = state.ipMasked
        ? KansoIpSnapshot.maskIp(rawPublic)
        : (rawPublic ?? '—');

    final isConnected =
        state.connectionState == KansoConnectionVisualState.connected;
    final isConnecting =
        state.connectionState == KansoConnectionVisualState.connecting;
    final (statusText, statusColor) = switch (state.connectionState) {
      KansoConnectionVisualState.disconnected => ('未运行', t.textTertiary),
      KansoConnectionVisualState.connecting => ('连接中', t.statusWarn),
      KansoConnectionVisualState.connected => ('运行中', t.statusGood),
      KansoConnectionVisualState.error => ('异常', t.statusError),
    };

    // Derive real-time 1-second RTT for quality rating (`优/良/中/差`):
    // Prefer the 1-second live TCP RTT probe, with fallback to activeNodeRttMs
    // or serviceProbes. Global mode while connected NEVER falls back to stale China IP.
    final isDirectOrChina = !isConnected ||
        state.runMode == KansoRunMode.direct ||
        (state.runMode != KansoRunMode.global &&
            KansoTelemetryService.isChinaIp(ip));
    int? qualityRtt = state.liveTcpRttMs ??
        (isDirectOrChina ? null : state.activeNodeRttMs);
    bool qualityErr = state.liveTcpRttFailed && qualityRtt == null;
    if (qualityRtt == null && !qualityErr) {
      final okProbes = state.serviceProbes
          .where((p) => !p.failed && !p.checking && p.rttMs != null)
          .map((p) => p.rttMs!)
          .toList()
        ..sort();
      if (okProbes.isNotEmpty) {
        qualityRtt = okProbes.first;
      } else if (state.serviceProbes.isNotEmpty &&
          state.serviceProbes.every((p) => p.failed && !p.checking)) {
        qualityErr = true;
      }
    }

    String uptimeLabel = '—';
    final since = state.connectedSince;
    if (since != null && isConnected) {
      final d = DateTime.now().difference(since);
      final hh = d.inHours.toString().padLeft(2, '0');
      final mm = (d.inMinutes % 60).toString().padLeft(2, '0');
      final ss = (d.inSeconds % 60).toString().padLeft(2, '0');
      uptimeLabel = '$hh:$mm:$ss';
    }

    return KansoSolidCard(
      padding: EdgeInsets.zero,
      glowColor: isConnected ? statusColor : t.accent,
      enableBorderBeam: isConnected || isConnecting,
      child: KansoMeshAuraBackground(
        active: isConnected || isConnecting,
        tint: statusColor,
        motionTier: state.settings.motionTier,
        child: Padding(
          padding: const EdgeInsets.all(KansoSpacing.s20),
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
                        KansoShimmerBadge(
                          label: statusText,
                          color: statusColor,
                          active: isConnected || isConnecting,
                          motionTier: state.settings.motionTier,
                          leading: KansoPulseDot(
                            size: 6,
                            active: isConnected || isConnecting,
                            color: statusColor,
                            motionTier: state.settings.motionTier,
                          ),
                        ),
                    const SizedBox(width: 8),
                    KansoAnimatedPress(
                      onTap: widget.onToggleMask,
                      child: Padding(
                        padding: const EdgeInsets.all(4),
                        child: Icon(
                          state.ipMasked
                              ? Icons.visibility_off_outlined
                              : Icons.visibility_outlined,
                          size: 15,
                          color: t.textTertiary,
                        ),
                      ),
                    ),
                    if (rawPublic != null && !state.ipMasked)
                      KansoAnimatedPress(
                        onTap: () => _copyIp(rawPublic),
                        child: Padding(
                          padding: const EdgeInsets.all(4),
                          child: AnimatedSwitcher(
                            duration: const Duration(milliseconds: 180),
                            child: Icon(
                              _copied
                                  ? Icons.check_rounded
                                  : Icons.copy_rounded,
                              key: ValueKey<bool>(_copied),
                              size: 14,
                              color: _copied ? t.statusGood : t.textTertiary,
                            ),
                          ),
                        ),
                      ),
                    if (ip?.ipAttributeBadge != null) ...<Widget>[
                      const SizedBox(width: 6),
                      Tooltip(
                        message:
                            '${ip!.asnCode != null ? '${ip.asnCode} · ' : ''}${ip.ipAttributeBadge}',
                        child: KansoRuleChip(
                          label: ip.ipAttributeBadge!,
                          tone: ip.isDatacenter || ip.ipOriginLabel == '广播'
                              ? KansoStatusKind.warn
                              : (ip.ipTypeLabel == '家庭宽带' ||
                                      ip.ipOriginLabel == '原生'
                                  ? KansoStatusKind.good
                                  : KansoStatusKind.neutral),
                        ),
                      ),
                    ],
                  ],
                ),
                const SizedBox(height: KansoSpacing.s16),
                Row(
                  children: <Widget>[
                    SizedBox(
                      width: 54,
                      height: 54,
                      child: Stack(
                        alignment: Alignment.center,
                        children: <Widget>[
                          KansoStatusOrb(
                            state: state.connectionState,
                            size: 54,
                            motionTier: state.settings.motionTier,
                          ),
                          if (state.ipRefreshing)
                            SizedBox(
                              width: 18,
                              height: 18,
                              child: CircularProgressIndicator(
                                strokeWidth: 2,
                                color: t.onAccent,
                              ),
                            ),
                        ],
                      ),
                    ),
                    const SizedBox(width: 14),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          KansoAnimatedPress(
                            onTap: () {
                              if (rawPublic != null && !state.ipMasked) {
                                _copyIp(rawPublic);
                              } else {
                                widget.onRefreshIp();
                              }
                            },
                            child: AnimatedSwitcher(
                              duration: MediaQuery.disableAnimationsOf(context)
                                  ? Duration.zero
                                  : const Duration(milliseconds: 260),
                              switchInCurve: const Cubic(0.16, 1.0, 0.3, 1.0),
                              switchOutCurve: Curves.easeIn,
                              layoutBuilder: (cur, prev) => Stack(
                                alignment: Alignment.centerLeft,
                                children: <Widget>[...prev, ?cur],
                              ),
                              transitionBuilder: (child, anim) => FadeTransition(
                                opacity: anim,
                                child: SlideTransition(
                                  position: Tween<Offset>(
                                    begin: const Offset(0, 0.16),
                                    end: Offset.zero,
                                  ).animate(anim),
                                  child: child,
                                ),
                              ),
                              child: Text(
                                shownIp,
                                key: ValueKey<String>(shownIp),
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: KansoTypography.codeMono(t.textPrimary)
                                    .copyWith(
                                  fontSize: 25,
                                  fontWeight: FontWeight.w700,
                                  letterSpacing: -0.5,
                                ),
                              ),
                            ),
                          ),
                          const SizedBox(height: 5),
                          Wrap(
                            spacing: 6,
                            runSpacing: 4,
                            children: <Widget>[
                              KansoRuleChip(
                                label: ip?.locationLabel ?? '点击刷新获取归属地',
                              ),
                              KansoQualityBadge(
                                rttMs: qualityRtt,
                                isError: qualityErr,
                                solid: true,
                              ),
                              InkWell(
                                borderRadius:
                                    BorderRadius.circular(KansoRadii.pill),
                                onTap: widget.onProbeLatency,
                                child: KansoRuleChip(
                                  label: qualityRtt != null && !qualityErr
                                      ? '$qualityRtt ms'
                                      : (qualityErr ? '超时 · 重测' : '测延迟'),
                                  tone: qualityRtt != null && !qualityErr
                                      ? (qualityRtt <= 260
                                          ? KansoStatusKind.good
                                          : (qualityRtt <= 500
                                              ? KansoStatusKind.warn
                                              : KansoStatusKind.error))
                                      : (qualityErr
                                          ? KansoStatusKind.error
                                          : KansoStatusKind.neutral),
                                ),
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
                const SizedBox(height: KansoSpacing.s12),
                // OriginKit live luminous data conduit beam
                KansoDataBeam(
                  active: isConnected || isConnecting,
                  inboundLabel: state.settings.useTunMode
                      ? 'Wintun TUN'
                      : 'Mix ${state.settings.localMixedPort}',
                  engineLabel: state.runMode == KansoRunMode.global
                      ? 'GLOBAL'
                      : (state.runMode == KansoRunMode.direct
                          ? 'DIRECT'
                          : 'XORULE'),
                  outboundLabel: state.runMode == KansoRunMode.direct
                      ? 'DIRECT'
                      : (state.activeNodeName ?? '未选节点'),
                  motionTier: state.settings.motionTier,
                ),
                const SizedBox(height: KansoSpacing.s12),
                Row(
                  children: <Widget>[
                    Expanded(
                      flex: 2,
                      child: Container(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 11,
                          vertical: 8,
                        ),
                        decoration: BoxDecoration(
                          color: t.surfaceSubtle,
                          borderRadius: BorderRadius.circular(KansoRadii.inner),
                        ),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: <Widget>[
                            Text(
                              '运行时长',
                              style: KansoTypography.badgeMicro(t.textTertiary),
                            ),
                            const SizedBox(height: 2),
                            Text(
                              uptimeLabel,
                              style: KansoTypography.codeMono(t.textPrimary)
                                  .copyWith(
                                fontSize: 12.5,
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                          ],
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      flex: 3,
                      child: Container(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 11,
                          vertical: 8,
                        ),
                        decoration: BoxDecoration(
                          color: t.surfaceSubtle,
                          borderRadius: BorderRadius.circular(KansoRadii.inner),
                        ),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: <Widget>[
                            Text(
                              '组织',
                              style: KansoTypography.badgeMicro(t.textTertiary),
                            ),
                            const SizedBox(height: 2),
                            Text(
                              ip?.isp ?? '—',
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style:
                                  KansoTypography.bodySecondary(t.textPrimary)
                                      .copyWith(
                                fontSize: 12.5,
                                fontWeight: FontWeight.w500,
                              ),
                            ),
                          ],
                        ),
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
            onToggle: widget.onToggle,
            size: 78,
            motionTier: state.settings.motionTier,
          ),
        ],
      ),
        ),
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
    this.fillHeight = false,
    this.footerIcon,
    this.footerTitle,
    this.footerValue,
    this.footerSub,
    this.footerQualityRtt,
    this.footerQualityErr = false,
    this.onFooterTap,
  });

  final String label;
  final IconData icon;
  final int? rateBps;
  final int peakBps;
  final int totalBytes;
  final List<double> samples;
  final Color tint;
  final bool fillHeight;
  final IconData? footerIcon;
  final String? footerTitle;
  final String? footerValue;
  final String? footerSub;
  final int? footerQualityRtt;
  final bool footerQualityErr;
  final VoidCallback? onFooterTap;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final compact = MediaQuery.sizeOf(context).width < 600;
    final body = Padding(
      padding: EdgeInsets.all(compact ? KansoSpacing.s12 : KansoSpacing.s16),
      child: Column(
        mainAxisSize: fillHeight ? MainAxisSize.max : MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        mainAxisAlignment: MainAxisAlignment.spaceBetween,
        children: <Widget>[
          Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              Row(
                children: <Widget>[
                  Container(
                    width: compact ? 24 : 28,
                    height: compact ? 24 : 28,
                    decoration: ShapeDecoration(
                      color: tint.withValues(alpha: 0.16),
                      shape: KansoShapes.squircle(
                        compact ? 8 : 9,
                        side: BorderSide(
                          color: tint.withValues(alpha: 0.35),
                          width: 0.8,
                        ),
                      ),
                    ),
                    child: Icon(icon, size: compact ? 13 : 15, color: tint),
                  ),
                  const SizedBox(width: 6),
                  Text(
                    label,
                    style: KansoTypography.bodySecondary(t.textSecondary)
                        .copyWith(
                      fontSize: compact ? 12 : 13,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                  const SizedBox(width: 4),
                  Expanded(
                    child: Align(
                      alignment: Alignment.centerRight,
                      child: FittedBox(
                        fit: BoxFit.scaleDown,
                        alignment: Alignment.centerRight,
                        child: Container(
                          padding: EdgeInsets.symmetric(
                            horizontal: compact ? 6 : 7,
                            vertical: 2.5,
                          ),
                          decoration: BoxDecoration(
                            color: tint.withValues(alpha: 0.11),
                            borderRadius:
                                BorderRadius.circular(KansoRadii.pill),
                            border: Border.all(
                              color: tint.withValues(alpha: 0.24),
                              width: 0.7,
                            ),
                          ),
                          child: Text(
                            '峰值 ${formatKansoRate(peakBps)}',
                            maxLines: 1,
                            style: KansoTypography.codeMono(tint).copyWith(
                              fontSize: 10.5,
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                        ),
                      ),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: KansoSpacing.s12),
              KansoSplitMetric(
                formatted:
                    rateBps == null ? '0 bps' : formatKansoRate(rateBps),
                valueSize: compact ? 26 : 32,
                unitSize: compact ? 12 : 13.5,
              ),
              const SizedBox(height: 4),
              Text(
                '累计 ${formatKansoBytes(totalBytes)}',
                style: KansoTypography.codeMono(t.textTertiary)
                    .copyWith(fontSize: 11.5),
              ),
            ],
          ),
          const SizedBox(height: KansoSpacing.s12),
          KansoSparkline(
            samples: samples,
            width: double.infinity,
            height: compact ? 54 : 68,
            color: tint,
            interactive: true,
            formatValue: (v) => formatKansoRate(v.round()),
          ),
          if (footerTitle != null) ...<Widget>[
            const SizedBox(height: 10),
            KansoAnimatedPress(
              onTap: onFooterTap,
              child: Container(
                padding: const EdgeInsets.symmetric(
                  horizontal: 10,
                  vertical: 7,
                ),
                decoration: BoxDecoration(
                  color: t.surfaceSubtle,
                  borderRadius: BorderRadius.circular(KansoRadii.inner),
                  border: Border.all(
                    color: t.borderHairline,
                    width: KansoRadii.hairlineWidth(context),
                  ),
                ),
                child: Row(
                  children: <Widget>[
                    if (footerIcon != null) ...<Widget>[
                      Icon(
                        footerIcon,
                        size: 13,
                        color: footerQualityErr
                            ? t.statusError
                            : (footerQualityRtt != null
                                ? t.statusGood
                                : t.textTertiary),
                      ),
                      const SizedBox(width: 6),
                    ],
                    Expanded(
                      child: Text(
                        footerTitle!,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: KansoTypography.badgeMicro(t.textSecondary)
                            .copyWith(fontSize: 11),
                      ),
                    ),
                    if (footerQualityRtt != null || footerQualityErr) ...<Widget>[
                      KansoQualityBadge(
                        rttMs: footerQualityRtt,
                        isError: footerQualityErr,
                        compact: true,
                      ),
                      const SizedBox(width: 6),
                    ] else if (footerSub != null && !compact) ...<Widget>[
                      Text(
                        footerSub!,
                        style: KansoTypography.codeMono(t.textTertiary)
                            .copyWith(fontSize: 10),
                      ),
                      const SizedBox(width: 6),
                    ],
                    Text(
                      footerValue ?? '—',
                      style: KansoTypography.codeMono(
                        footerQualityErr
                            ? t.statusError
                            : (footerQualityRtt != null
                                ? t.statusGood
                                : t.textPrimary),
                      ).copyWith(
                        fontSize: 11.5,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ],
        ],
      ),
    );
    return KansoSolidCard(
      padding: EdgeInsets.zero,
      glowColor: tint,
      child: Column(
        mainAxisSize: fillHeight ? MainAxisSize.max : MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          // BoardUI / Awesmos luminous top accent hairline
          Container(
            height: 2,
            decoration: BoxDecoration(
              gradient: LinearGradient(
                colors: <Color>[
                  tint.withValues(alpha: 0.0),
                  tint.withValues(alpha: 0.85),
                  tint.withValues(alpha: 0.0),
                ],
              ),
            ),
          ),
          if (fillHeight) Expanded(child: body) else body,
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
    final desc = active?.displayName ?? '未选择配置，全部直连';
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
    final disableAnim = MediaQuery.disableAnimationsOf(context);
    final badgeBg = value ? t.accent : t.surfaceSubtle;
    final badgeFg = value ? t.onAccent : t.textSecondary;
    return KansoSolidCard(
      padding: const EdgeInsets.symmetric(
        horizontal: KansoSpacing.s16,
        vertical: KansoSpacing.s12,
      ),
      selected: value && activeHighlight,
      glowColor: value ? t.accent : null,
      onTap: () => onChanged(!value),
      child: Row(
        children: <Widget>[
          AnimatedContainer(
            duration: disableAnim ? Duration.zero : KansoMotion.durationFast,
            width: 38,
            height: 38,
            decoration: BoxDecoration(
              color: badgeBg,
              borderRadius: BorderRadius.circular(12),
              boxShadow: value
                  ? <BoxShadow>[
                      BoxShadow(
                        color: t.accent.withValues(alpha: 0.34),
                        blurRadius: 12,
                        offset: const Offset(0, 2),
                      ),
                    ]
                  : null,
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
          KansoToggleSwitch(value: value, onChanged: onChanged),
        ],
      ),
    );
  }
}

class _LanIpCard extends StatefulWidget {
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
  State<_LanIpCard> createState() => _LanIpCardState();
}

class _LanIpCardState extends State<_LanIpCard> {
  bool _copied = false;

  Future<void> _copy(String ip) async {
    await Clipboard.setData(ClipboardData(text: ip));
    if (!mounted) return;
    setState(() => _copied = true);
    KansoToast.show(
      context,
      message: '已复制内网 IP',
      tone: KansoStatusKind.good,
    );
    Future<void>.delayed(const Duration(milliseconds: 1200), () {
      if (mounted) setState(() => _copied = false);
    });
  }

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final raw = widget.ipInfo?.localIp;
    final shown = widget.masked ? KansoIpSnapshot.maskIp(raw) : (raw ?? '—');
    return KansoSolidCard(
      padding: const EdgeInsets.all(KansoSpacing.s16),
      onTap: widget.onTap,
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
              if (raw != null && !widget.masked)
                KansoAnimatedPress(
                  onTap: () => _copy(raw),
                  child: Padding(
                    padding: const EdgeInsets.all(2),
                    child: AnimatedSwitcher(
                      duration: const Duration(milliseconds: 180),
                      child: Icon(
                        _copied ? Icons.check_rounded : Icons.copy_rounded,
                        key: ValueKey<bool>(_copied),
                        size: 14,
                        color: _copied ? t.statusGood : t.textTertiary,
                      ),
                    ),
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
                .copyWith(fontSize: 19, fontWeight: FontWeight.w700),
          ),
          const SizedBox(height: 10),
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 7),
            decoration: BoxDecoration(
              color: t.surfaceSubtle,
              borderRadius: BorderRadius.circular(KansoRadii.inner),
            ),
            child: Row(
              children: <Widget>[
                Icon(Icons.wifi_tethering_rounded,
                    size: 15, color: widget.allowLan ? t.accent : t.textSecondary),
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
                        widget.allowLan ? '已开启' : '已关闭',
                        style: KansoTypography.bodySecondary(
                          widget.allowLan ? t.statusGood : t.textTertiary,
                        ).copyWith(fontSize: 10.5),
                      ),
                    ],
                  ),
                ),
                KansoToggleSwitch(
                  value: widget.allowLan,
                  onChanged: widget.onToggleLan,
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
    final monogram = probe.label.toLowerCase().contains('github')
        ? 'GH'
        : (probe.label.contains('哔哩')
            ? 'B'
            : (probe.label.isEmpty ? '?' : probe.label[0].toUpperCase()));
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
      decoration: BoxDecoration(
        color: t.surfaceSubtle,
        borderRadius: BorderRadius.circular(KansoRadii.inner),
      ),
      child: Row(
        children: <Widget>[
          Container(
            width: 24,
            height: 24,
            alignment: Alignment.center,
            decoration: BoxDecoration(
              color: t.surface,
              borderRadius: BorderRadius.circular(7),
            ),
            child: Text(
              monogram,
              style: KansoTypography.badgeMicro(t.textPrimary).copyWith(
                fontSize: 10,
                fontWeight: FontWeight.w700,
              ),
            ),
          ),
          const SizedBox(width: 8),
          Text(
            probe.label,
            style: KansoTypography.bodyPrimary(t.textPrimary)
                .copyWith(fontWeight: FontWeight.w600, fontSize: 12),
          ),
          const Spacer(),
          if (!probe.checking && (probe.rttMs != null || probe.failed)) ...<Widget>[
            KansoQualityBadge(
              rttMs: probe.rttMs,
              isError: probe.failed,
              compact: true,
            ),
            const SizedBox(width: 6),
          ],
          KansoStatusDot(kind: tone, size: 5.5),
          const SizedBox(width: 6),
          Text(
            text,
            maxLines: 1,
            textAlign: TextAlign.right,
            overflow: TextOverflow.ellipsis,
            style: KansoTypography.codeMono(
              probe.failed ? t.statusError : t.textPrimary,
            ).copyWith(fontSize: 11.5, fontWeight: FontWeight.w600),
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
    final totalRss = appRssBytes ?? kernelMemBytes;
    final kernB = kernelMemBytes ?? 0;
    final uiB = totalRss != null ? (totalRss - kernB).clamp(0, totalRss) : 0;
    final total = (totalRss != null && totalRss > 0) ? totalRss : null;
    final appRatio =
        (total != null && total > 0) ? (uiB / total).clamp(0.0, 1.0) : 0.0;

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
          KansoSplitMetric(
            formatted: total == null ? '—' : formatKansoBytes(total),
            valueSize: 24,
            unitSize: 12.5,
          ),
          const SizedBox(height: 12),
          Builder(
            builder: (context) {
              final rawKernFlex = (total != null && total > 0)
                  ? ((kernB / total).clamp(0.0, 1.0) * 1000).round()
                  : 0;
              final kernFlex = kernB > 0 ? rawKernFlex.clamp(45, 950) : 0;
              final appFlex =
                  (appRatio * 1000).round().clamp(0, 1000 - kernFlex);
              final remFlex = (1000 - appFlex - kernFlex).clamp(0, 1000);
              return Container(
                height: 6,
                decoration: BoxDecoration(
                  color: t.surfaceSubtle,
                  borderRadius: BorderRadius.circular(KansoRadii.pill),
                ),
                clipBehavior: Clip.antiAlias,
                child: Row(
                  children: <Widget>[
                    if (appFlex > 0)
                      Expanded(
                        flex: appFlex,
                        child: Container(height: 6, color: t.accent),
                      ),
                    if (kernFlex > 0)
                      Expanded(
                        flex: kernFlex,
                        child: Container(height: 6, color: t.statusGood),
                      ),
                    if (remFlex > 0)
                      Expanded(
                        flex: remFlex,
                        child: const SizedBox(height: 6),
                      ),
                  ],
                ),
              );
            },
          ),
          const SizedBox(height: 8),
          Row(
            children: <Widget>[
              Container(
                width: 6,
                height: 6,
                decoration: BoxDecoration(
                  color: t.accent,
                  shape: BoxShape.circle,
                ),
              ),
              const SizedBox(width: 5),
              Expanded(
                child: Text(
                  '应用 ${formatKansoBytes(total != null ? uiB : appRssBytes)}',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: KansoTypography.codeMono(t.textSecondary)
                      .copyWith(fontSize: 10.5),
                ),
              ),
              if (kernelMemBytes != null) ...<Widget>[
                Container(
                  width: 6,
                  height: 6,
                  decoration: BoxDecoration(
                    color: t.statusGood,
                    shape: BoxShape.circle,
                  ),
                ),
                const SizedBox(width: 5),
              ],
              Text(
                kernelMemBytes != null
                    ? 'Xo 内核 ${formatKansoBytes(kernelMemBytes)}'
                    : 'Xo 未启动',
                style: KansoTypography.codeMono(
                  kernelMemBytes != null ? t.statusGood : t.textTertiary,
                ).copyWith(fontSize: 10.5),
              ),
            ],
          ),
        ],
      ),
    );
  }
}

class _LiveConnectionTableCard extends StatefulWidget {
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

  @override
  State<_LiveConnectionTableCard> createState() =>
      _LiveConnectionTableCardState();
}

class _LiveConnectionTableCardState extends State<_LiveConnectionTableCard> {
  int? _expandedEventId;

  String _fmtStageUs(int us) {
    if (us <= 0) return '0 ms';
    if (us < 1000) return '$us µs';
    return '${(us / 1000).toStringAsFixed(1)} ms';
  }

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
    final tab = widget.tab;
    final activeConns = widget.activeConns;
    final activeRows = widget.activeConnList.take(8).toList(growable: false);
    final recentRows = widget.recentEvents.take(8).toList(growable: false);
    final dnsRows = widget.dnsQueries.take(8).toList(growable: false);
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
              KansoFilterPill(
                label: '实时连接',
                count: activeConns,
                selected: tab == _LiveTableTab.active,
                onTap: () => widget.onTabChanged(_LiveTableTab.active),
              ),
              const SizedBox(width: 6),
              KansoFilterPill(
                label: '最近请求',
                count: widget.recentEvents.length,
                selected: tab == _LiveTableTab.recent,
                onTap: () => widget.onTabChanged(_LiveTableTab.recent),
              ),
              const SizedBox(width: 6),
              KansoFilterPill(
                label: 'DNS 查询',
                count: widget.dnsQueries.length,
                selected: tab == _LiveTableTab.dns,
                onTap: () => widget.onTabChanged(_LiveTableTab.dns),
              ),
              const Spacer(),
              KansoActionButton(
                label: '洞察',
                icon: Icons.north_east_rounded,
                height: 28,
                onPressed: widget.onOpenAll,
              ),
            ],
          ),
          const SizedBox(height: KansoSpacing.s12),
          // Soft Tonal Sub-Surface Table Header Strip
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 7),
            decoration: BoxDecoration(
              color: t.surfaceSubtle,
              borderRadius: BorderRadius.circular(8),
            ),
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
          KansoTabTransition(
            childKey: ValueKey<_LiveTableTab>(tab),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                if (isEmpty)
                  Padding(
                    padding: const EdgeInsets.symmetric(vertical: 42),
                    child: Center(
                      child: Column(
                        mainAxisSize: MainAxisSize.min,
                        children: <Widget>[
                          Container(
                            width: 40,
                            height: 40,
                            decoration: BoxDecoration(
                              color: t.surfaceSubtle,
                              shape: BoxShape.circle,
                            ),
                            child: Icon(
                              tab == _LiveTableTab.dns
                                  ? Icons.dns_outlined
                                  : Icons.swap_vert_rounded,
                              size: 18,
                              color: t.textTertiary,
                            ),
                          ),
                          const SizedBox(height: 10),
                          Text(
                            tab == _LiveTableTab.active
                                ? (activeConns > 0 ? '连接正在握手中…' : '当前无活跃连接')
                                : '暂无记录',
                            style: KansoTypography.bodySecondary(t.textTertiary),
                          ),
                        ],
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
              Builder(
                builder: (context) {
                  final row = recentRows[i];
                  final isExpanded = _expandedEventId == row.eventId;
                  return Column(
                    mainAxisSize: MainAxisSize.min,
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: <Widget>[
                      KansoInteractiveRow(
                        selected: isExpanded,
                        padding: const EdgeInsets.symmetric(
                          horizontal: 6,
                          vertical: 9,
                        ),
                        onTap: () => setState(() {
                          _expandedEventId = isExpanded ? null : row.eventId;
                        }),
                        child: Row(
                          children: <Widget>[
                            Expanded(
                              flex: 3,
                              child: Row(
                                children: <Widget>[
                                  AnimatedRotation(
                                    turns: isExpanded ? 0.25 : 0.0,
                                    duration: const Duration(milliseconds: 180),
                                    curve: KansoMotion.curveEaseOut,
                                    child: Icon(
                                      Icons.chevron_right_rounded,
                                      size: 14,
                                      color: isExpanded
                                          ? t.accent
                                          : t.textTertiary,
                                    ),
                                  ),
                                  const SizedBox(width: 4),
                                  Expanded(
                                    child: Text(
                                      row.targetDisplay,
                                      maxLines: 1,
                                      overflow: TextOverflow.ellipsis,
                                      style: KansoTypography.codeMono(
                                        t.textPrimary,
                                      ).copyWith(fontSize: 12),
                                    ),
                                  ),
                                ],
                              ),
                            ),
                            SizedBox(
                              width: 82,
                              child: Text(
                                row.inboundProto,
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: KansoTypography.codeMono(t.textSecondary)
                                    .copyWith(fontSize: 11),
                              ),
                            ),
                            Expanded(
                              flex: 2,
                              child: Text(
                                row.outboundLabel,
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: KansoTypography.bodySecondary(
                                  row.endReason == 'normal'
                                      ? t.accent
                                      : t.statusWarn,
                                ).copyWith(fontSize: 12),
                              ),
                            ),
                            SizedBox(
                              width: 72,
                              child: Text(
                                formatKansoBytes(row.bytesDown),
                                textAlign: TextAlign.right,
                                style: KansoTypography.codeMono(t.textSecondary)
                                    .copyWith(fontSize: 11.5),
                              ),
                            ),
                            SizedBox(
                              width: 72,
                              child: Text(
                                formatKansoBytes(row.bytesUp),
                                textAlign: TextAlign.right,
                                style: KansoTypography.codeMono(t.textSecondary)
                                    .copyWith(fontSize: 11.5),
                              ),
                            ),
                          ],
                        ),
                      ),
                      // Inline X-Ray 4-stage timing inspector (`WorkbenchView` parity)
                      AnimatedCrossFade(
                        duration: const Duration(milliseconds: 220),
                        sizeCurve: KansoMotion.curveEaseOut,
                        crossFadeState: isExpanded
                            ? CrossFadeState.showSecond
                            : CrossFadeState.showFirst,
                        firstChild: const SizedBox.shrink(),
                        secondChild: Container(
                          margin: const EdgeInsets.fromLTRB(8, 2, 8, 8),
                          padding: const EdgeInsets.all(10),
                          decoration: BoxDecoration(
                            color: t.surfaceSubtle,
                            borderRadius:
                                BorderRadius.circular(KansoRadii.inner),
                            border: Border.all(
                              color: t.borderHairline,
                              width: KansoRadii.hairlineWidth(context),
                            ),
                          ),
                          child: Row(
                            children: <Widget>[
                              Expanded(
                                child: Wrap(
                                  spacing: 12,
                                  runSpacing: 6,
                                  children: <Widget>[
                                    for (final st in row.stages.take(4))
                                      Column(
                                        crossAxisAlignment:
                                            CrossAxisAlignment.start,
                                        children: <Widget>[
                                          Text(
                                            st.label,
                                            style: KansoTypography.badgeMicro(
                                              t.textTertiary,
                                            ).copyWith(fontSize: 9.5),
                                          ),
                                          Text(
                                            _fmtStageUs(st.durationMicros),
                                            style: KansoTypography.codeMono(
                                              t.accent,
                                            ).copyWith(
                                              fontSize: 11,
                                              fontWeight: FontWeight.w600,
                                            ),
                                          ),
                                        ],
                                      ),
                                  ],
                                ),
                              ),
                              KansoActionButton(
                                label: '瀑布图',
                                icon: Icons.waterfall_chart_rounded,
                                height: 26,
                                onPressed: () => _openEventDetail(context, row),
                              ),
                            ],
                          ),
                        ),
                      ),
                    ],
                  );
                },
              ),
              if (i < recentRows.length - 1)
                Divider(height: 1, color: t.borderHairline),
            ],
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _th(KansoThemeTokens t, String label, {bool right = false}) {
    return Text(
      label,
      textAlign: right ? TextAlign.right : TextAlign.left,
      style: KansoTypography.labelOverline(t.textTertiary),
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
      onTap: onOpenNodes,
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
            const SizedBox(height: 12),
            for (final g in groups.take(5))
              Container(
                margin: const EdgeInsets.only(bottom: 7),
                padding: const EdgeInsets.symmetric(
                  horizontal: 11,
                  vertical: 8,
                ),
                decoration: BoxDecoration(
                  color: t.surfaceSubtle,
                  borderRadius: BorderRadius.circular(KansoRadii.inner),
                ),
                child: Row(
                  children: <Widget>[
                    Expanded(
                      child: Text(
                        g.name,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: KansoTypography.bodyPrimary(t.textPrimary)
                            .copyWith(
                          fontSize: 12.5,
                          fontWeight: FontWeight.w500,
                        ),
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
              kv('总进程内存 (RSS)', formatKansoBytes(st.appRssBytes)),
              kv(
                'Xo 内核占用 (同进程)',
                st.memBytes != null ? formatKansoBytes(st.memBytes) : '未启动',
                valueColor:
                    st.memBytes != null ? t.statusGood : t.textTertiary,
              ),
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
              KansoToggleSwitch(value: allowLan, onChanged: onToggleLan),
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

class _DockIconButton extends StatefulWidget {
  const _DockIconButton({
    required this.icon,
    required this.tooltip,
    required this.onTap,
  });

  final IconData icon;
  final String tooltip;
  final VoidCallback onTap;

  @override
  State<_DockIconButton> createState() => _DockIconButtonState();
}

class _DockIconButtonState extends State<_DockIconButton> {
  bool _hovered = false;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final disableAnim = MediaQuery.disableAnimationsOf(context);
    return Tooltip(
      message: widget.tooltip,
      child: MouseRegion(
        onEnter: (_) => setState(() => _hovered = true),
        onExit: (_) => setState(() => _hovered = false),
        child: KansoAnimatedPress(
          onTap: widget.onTap,
          child: AnimatedContainer(
            duration: disableAnim ? Duration.zero : KansoMotion.durationFast,
            width: 36,
            height: 36,
            decoration: BoxDecoration(
              color: _hovered ? t.surfaceElevated : t.surface,
              shape: BoxShape.circle,
            ),
            child: Icon(
              widget.icon,
              size: 17,
              color: _hovered ? t.textPrimary : t.textSecondary,
            ),
          ),
        ),
      ),
    );
  }
}
