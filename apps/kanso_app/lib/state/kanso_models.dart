import 'dart:convert';

import 'package:material_ui/material_ui.dart';

import '../design/kanso_design.dart';
import 'kanso_ip_info.dart';
import 'kanso_service_probe.dart';

/// Top-level orthogonal run mode (ARCHITECTURE.md §10.2).
/// Never use bare word "代理" for run mode.
enum KansoRunMode {
  rule('分流'),
  global('全局'),
  direct('直连');

  const KansoRunMode(this.label);
  final String label;
}

/// Rule preset (Extensions → Override Rules).
enum KansoRulePreset {
  bypassCn('绕过大陆'),
  allowlist('仅限名单'),
  upstream('订阅原样'),
  purifyOnly('仅净化');

  const KansoRulePreset(this.label);
  final String label;
}

/// Transport profile preset (Settings → Connection & Anti-Censorship).
enum KansoTransportPreset {
  balanced('均衡'),
  fast('高速'),
  stealth('隐蔽');

  const KansoTransportPreset(this.label);
  final String label;
}

/// Six named override rule lanes (never fragile numeric indices).
enum KansoOverrideLane {
  emergencyTop('EmergencyTop', '紧急置顶'),
  globalPrepend('GlobalPrepend', '全局前置'),
  profilePrepend('ProfilePrepend', '配置前置'),
  upstreamBase('UpstreamBase', '订阅基础'),
  preMatchAppend('PreMatchAppend', '兜底前追加'),
  finalFallback('FinalFallback', '最终兜底');

  const KansoOverrideLane(this.id, this.label);
  final String id;
  final String label;
}

enum KansoDnsMode { fakeIp, realIp }

enum KansoIpv6Policy { takeOver, ipv4OnlyBlockV6, followNetwork }

/// Display mode for the Overview EvilCharts donut (`上传/下载`, `代理/直连`, or `全维4段`).
enum KansoTrafficChartMode { upDown, proxyDirect, fourWay }

enum KansoStatsWindow { day, week, month }

enum KansoStatsDimension { domain, process, node, group, action }

/// Honest capability descriptor mirrored from `xo_ctl::frb_api::XoFrbCapabilityStatus`.
@immutable
class KansoCapability {
  const KansoCapability({
    required this.id,
    required this.supported,
    this.phaseHint,
    required this.detail,
  });

  final String id;
  final bool supported;
  final String? phaseHint;
  final String detail;
}

/// Result of a real end-to-end node latency / download speed probe.
@immutable
class KansoNodeProbeResult {
  const KansoNodeProbeResult({
    required this.ok,
    this.rttMs,
    this.handshakeMs,
    this.httpStatus,
    this.downBps,
    this.speedBytes = 0,
    this.error,
    this.speedError,
  });

  final bool ok;
  final int? rttMs;
  final int? handshakeMs;
  final int? httpStatus;
  final int? downBps;
  final int speedBytes;
  final String? error;
  final String? speedError;
}

/// Proxy node summary (no raw credentials exposed in list views).
@immutable
class KansoProxyNode {
  const KansoProxyNode({
    required this.endpointHashHex,
    required this.displayName,
    required this.protocol,
    this.encryption = '',
    this.flow,
    this.sni,
    required this.security,
    required this.transport,
    required this.server,
    required this.port,
    this.nodeJson = '',
    this.rttMs,
    this.handshakeMs,
    this.httpStatus,
    this.downBps,
    this.speedBytes = 0,
    this.isError = false,
    this.probeError,
    this.speedError,
    this.lastTestedAt,
    this.sparkline = const <double>[],
  });

  final String endpointHashHex;
  final String displayName;
  final String protocol;
  final String encryption;
  final String? flow;
  final String? sni;
  final String security;
  final String transport;
  final String server;
  final int port;
  final String nodeJson;
  final int? rttMs;
  final int? handshakeMs;
  final int? httpStatus;
  final int? downBps;
  final int speedBytes;
  final bool isError;
  final String? probeError;
  final String? speedError;
  final DateTime? lastTestedAt;
  final List<double> sparkline;

  /// Returns `true` when the underlying node JSON declares `skip_cert_verify == true`
  /// (e.g. imported from an untrusted subscription with `insecure=1` / `allowInsecure=true`).
  bool get skipsCertVerify {
    if (nodeJson.isEmpty) return false;
    try {
      final decoded = jsonDecode(nodeJson);
      if (decoded is! Map<String, dynamic>) return false;
      final spec = decoded['spec'];
      if (spec is! Map<String, dynamic>) return false;
      final sec = spec['security'];
      if (sec is Map<String, dynamic>) {
        if (sec['skip_cert_verify'] == true) return true;
        final tls = sec['Tls'] ?? sec['tls'];
        if (tls is Map<String, dynamic> && tls['skip_cert_verify'] == true) {
          return true;
        }
      }
      final proto = spec['protocol'];
      if (proto is Map<String, dynamic>) {
        for (final v in proto.values) {
          if (v is Map<String, dynamic> && v['skip_cert_verify'] == true) {
            return true;
          }
        }
      }
    } catch (_) {}
    return false;
  }

  /// Return `nodeJson` with `skip_cert_verify` forced to `false` when
  /// [enforceTlsCertVerify] is enabled in global Settings.
  String sanitizedNodeJson({required bool enforceTlsCertVerify}) {
    if (!enforceTlsCertVerify || !skipsCertVerify) return nodeJson;
    try {
      final decoded = jsonDecode(nodeJson);
      if (decoded is! Map<String, dynamic>) return nodeJson;
      final spec = decoded['spec'];
      if (spec is Map<String, dynamic>) {
        final sec = spec['security'];
        if (sec is Map<String, dynamic>) {
          if (sec.containsKey('skip_cert_verify')) {
            sec['skip_cert_verify'] = false;
          }
          final tls = sec['Tls'] ?? sec['tls'];
          if (tls is Map<String, dynamic> && tls.containsKey('skip_cert_verify')) {
            tls['skip_cert_verify'] = false;
          }
        }
        final proto = spec['protocol'];
        if (proto is Map<String, dynamic>) {
          for (final v in proto.values) {
            if (v is Map<String, dynamic> && v.containsKey('skip_cert_verify')) {
              v['skip_cert_verify'] = false;
            }
          }
        }
      }
      return jsonEncode(decoded);
    } catch (_) {
      return nodeJson;
    }
  }

  KansoProxyNode copyWithProbe(KansoNodeProbeResult probe) {
    final nextSpark = <double>[
      ...sparkline,
      if (probe.ok && probe.rttMs != null) probe.rttMs!.toDouble(),
    ];
    final trimmed =
        nextSpark.length > 16 ? nextSpark.sublist(nextSpark.length - 16) : nextSpark;
    return KansoProxyNode(
      endpointHashHex: endpointHashHex,
      displayName: displayName,
      protocol: protocol,
      encryption: encryption,
      flow: flow,
      sni: sni,
      security: security,
      transport: transport,
      server: server,
      port: port,
      nodeJson: nodeJson,
      rttMs: probe.rttMs,
      handshakeMs: probe.handshakeMs,
      httpStatus: probe.httpStatus,
      downBps: probe.downBps ?? downBps,
      speedBytes: probe.speedBytes > 0 ? probe.speedBytes : speedBytes,
      isError: !probe.ok,
      probeError: probe.error,
      speedError: probe.speedError,
      lastTestedAt: DateTime.now(),
      sparkline: trimmed,
    );
  }
}

/// Proxy group descriptor.
@immutable
class KansoProxyGroup {
  const KansoProxyGroup({
    required this.name,
    required this.kind,
    required this.memberCount,
    this.failClosed = false,
    this.selectedMember,
  });

  final String name;
  final String kind;
  final int memberCount;
  final bool failClosed;
  final String? selectedMember;

  KansoProxyGroup copyWith({
    String? name,
    String? kind,
    int? memberCount,
    bool? failClosed,
    String? selectedMember,
  }) {
    return KansoProxyGroup(
      name: name ?? this.name,
      kind: kind ?? this.kind,
      memberCount: memberCount ?? this.memberCount,
      failClosed: failClosed ?? this.failClosed,
      selectedMember: selectedMember ?? this.selectedMember,
    );
  }
}

/// Real-time active connection row exposed by `XoEngine`.
@immutable
class KansoActiveConn {
  const KansoActiveConn({
    required this.connId,
    required this.compileGen,
    this.ruleId,
    required this.inboundProto,
    required this.targetDisplay,
    this.processName,
    required this.outboundLabel,
    required this.action,
    required this.bytesUp,
    required this.bytesDown,
    required this.handshakeUs,
    required this.startedUnixMs,
  });

  final int connId;
  final int compileGen;
  final int? ruleId;
  final String inboundProto;
  final String targetDisplay;
  final String? processName;
  final String outboundLabel;
  final String action;
  final int bytesUp;
  final int bytesDown;
  final int handshakeUs;
  final int startedUnixMs;
}

/// Real DNS query metadata record emitted by `XoEngine`.
@immutable
class KansoDnsEvent {
  const KansoDnsEvent({
    required this.eventId,
    required this.tsUnixMs,
    required this.domain,
    required this.qtype,
    required this.cacheHit,
    required this.latencyUs,
    required this.resultSummary,
    required this.failed,
  });

  final int eventId;
  final int tsUnixMs;
  final String domain;
  final String qtype;
  final bool cacheHit;
  final int latencyUs;
  final String resultSummary;
  final bool failed;
}

/// Hourly traffic bucket aggregated inside `XoStatsAggregator`.
@immutable
class KansoHourlyBucket {
  const KansoHourlyBucket({
    required this.hourBucket,
    required this.bytesUp,
    required this.bytesDown,
    required this.connCount,
    required this.blockedCount,
  });

  final int hourBucket;
  final int bytesUp;
  final int bytesDown;
  final int connCount;
  final int blockedCount;
}

/// Timeline event row enriched strictly by `(compile_gen, rule_id)`.
@immutable
class KansoTimelineRow {
  const KansoTimelineRow({
    required this.eventId,
    required this.compileGen,
    required this.tsUnixMs,
    required this.inboundProto,
    required this.targetDisplay,
    required this.outboundLabel,
    required this.action,
    required this.bytesUp,
    required this.bytesDown,
    required this.endReason,
    this.ruleId,
    this.processName,
    this.ruleRawText,
    this.ruleLane,
    this.archivedGen = false,
    this.stages = const <KansoWaterfallStage>[],
  });

  final int eventId;
  final int compileGen;
  final int? ruleId;
  final int tsUnixMs;
  final String inboundProto;
  final String targetDisplay;
  final String? processName;
  final String outboundLabel;
  final String action;
  final int bytesUp;
  final int bytesDown;
  final String endReason;
  final String? ruleRawText;
  final String? ruleLane;
  final bool archivedGen;
  final List<KansoWaterfallStage> stages;
}

/// Override rule entry tracked inside one of the 6 named lanes.
@immutable
class KansoOverrideRuleItem {
  const KansoOverrideRuleItem({
    required this.id,
    required this.lane,
    required this.ruleText,
    this.status = 'Applied',
    this.note,
  });

  final String id;
  final KansoOverrideLane lane;
  final String ruleText;
  final String status;
  final String? note;

  KansoOverrideRuleItem copyWith({
    KansoOverrideLane? lane,
    String? ruleText,
    String? status,
  }) {
    return KansoOverrideRuleItem(
      id: id,
      lane: lane ?? this.lane,
      ruleText: ruleText ?? this.ruleText,
      status: status ?? this.status,
      note: note,
    );
  }
}

/// Result of direct `xo-router::evaluate()` + What-If overlay simulation.
@immutable
class KansoSimResult {
  const KansoSimResult({
    required this.compileGen,
    this.beforeRuleId,
    required this.beforeTarget,
    this.afterRuleId,
    required this.afterTarget,
    required this.fromOverlay,
    required this.changed,
    this.skippedReasons = const <String>[],
  });

  final int compileGen;
  final int? beforeRuleId;
  final String beforeTarget;
  final int? afterRuleId;
  final String afterTarget;
  final bool fromOverlay;
  final bool changed;
  final List<String> skippedReasons;
}

/// Real on-disk storage report from `xo-ctl`.
@immutable
class KansoStorageInfo {
  const KansoStorageInfo({
    required this.privateDbDir,
    required this.sharedExchangeDir,
    required this.metaDbBytes,
    required this.statsDbBytes,
  });

  final String privateDbDir;
  final String sharedExchangeDir;
  final int metaDbBytes;
  final int statsDbBytes;
}

/// Single row inside traffic ranking report.
@immutable
class KansoTrafficRow {
  const KansoTrafficRow({
    required this.key,
    required this.bytesUp,
    required this.bytesDown,
    required this.connCount,
    required this.blockedCount,
  });

  final String key;
  final int bytesUp;
  final int bytesDown;
  final int connCount;
  final int blockedCount;
}

/// Real traffic ranking report (null in state when unmeasured).
@immutable
class KansoTrafficReport {
  const KansoTrafficReport({
    required this.window,
    required this.dimension,
    required this.supportsProcessStats,
    required this.currentTotalBytes,
    required this.previousTotalBytes,
    required this.entries,
  });

  final KansoStatsWindow window;
  final KansoStatsDimension dimension;
  final bool supportsProcessStats;
  final int currentTotalBytes;
  final int previousTotalBytes;
  final List<KansoTrafficRow> entries;
}

/// All 7 Settings groups persisted in runtime state.
@immutable
class KansoSettingsState {
  const KansoSettingsState({
    this.transportPreset = KansoTransportPreset.balanced,
    this.defaultRunMode = KansoRunMode.rule,
    this.loopbackExempt = true,
    this.useTunMode = false,
    this.dnsMode = KansoDnsMode.fakeIp,
    this.serveStale = true,
    this.ipv6Policy = KansoIpv6Policy.takeOver,
    this.cleanupOnExit = true,
    this.disableSmhnr = false,
    this.wfpKillSwitch = false,
    this.enforceTlsCertVerify = false,
    this.iosStrictAllNetworks = false,
    this.launchMinimized = false,
    this.gameBypassList = const <String>[],
    this.themeMode = ThemeMode.system,
    this.accentPreset = KansoAccentPreset.cobalt,
    this.glassMode = KansoGlassMaterialMode.auto,
    this.motionTier = KansoMotionTier.standard,
    this.hapticsEnabled = true,
    this.localeCode = 'zh',
    this.captureAutoOffMinutes = 15,
    this.pinningBypassEnabled = true,
    this.ruleSourceMirror = 'v2fly/domain-list-community',
    this.localMixedPort = 7890,
    this.allowLan = false,
    this.globalHotkey = 'Ctrl+Shift+K',
    this.minimizeToTrayOnClose = true,
    this.sidebarCollapsed = true,
    this.maxHistoryEvents = 1000,
    this.trafficChartMode = KansoTrafficChartMode.upDown,
  });

  final KansoTransportPreset transportPreset;
  final KansoRunMode defaultRunMode;
  final bool loopbackExempt;
  final bool useTunMode;
  final KansoDnsMode dnsMode;
  final bool serveStale;
  final KansoIpv6Policy ipv6Policy;
  final bool cleanupOnExit;
  final bool disableSmhnr;
  final bool wfpKillSwitch;
  /// Force TLS certificate verification globally, ignoring subscription `insecure=1`.
  final bool enforceTlsCertVerify;
  /// iOS `NEPacketTunnelNetworkSettings.includeAllNetworks` strict mode.
  final bool iosStrictAllNetworks;
  final bool launchMinimized;
  final List<String> gameBypassList;
  final ThemeMode themeMode;
  final KansoAccentPreset accentPreset;
  final KansoGlassMaterialMode glassMode;
  final KansoMotionTier motionTier;
  final bool hapticsEnabled;
  final String localeCode;
  final int captureAutoOffMinutes;
  final bool pinningBypassEnabled;
  final String ruleSourceMirror;
  final int localMixedPort;
  final bool allowLan;
  final String globalHotkey;
  final bool minimizeToTrayOnClose;
  final bool sidebarCollapsed;
  /// Max recent request records retained (`1000`, `5000`, or `0` = unlimited).
  final int maxHistoryEvents;
  /// Overview traffic donut display mode (`upDown` / `proxyDirect` / `fourWay`).
  final KansoTrafficChartMode trafficChartMode;

  KansoSettingsState copyWith({
    KansoTransportPreset? transportPreset,
    KansoRunMode? defaultRunMode,
    bool? loopbackExempt,
    bool? useTunMode,
    KansoDnsMode? dnsMode,
    bool? serveStale,
    KansoIpv6Policy? ipv6Policy,
    bool? cleanupOnExit,
    bool? disableSmhnr,
    bool? wfpKillSwitch,
    bool? enforceTlsCertVerify,
    bool? iosStrictAllNetworks,
    bool? launchMinimized,
    List<String>? gameBypassList,
    ThemeMode? themeMode,
    KansoAccentPreset? accentPreset,
    KansoGlassMaterialMode? glassMode,
    KansoMotionTier? motionTier,
    bool? hapticsEnabled,
    String? localeCode,
    int? captureAutoOffMinutes,
    bool? pinningBypassEnabled,
    String? ruleSourceMirror,
    int? localMixedPort,
    bool? allowLan,
    String? globalHotkey,
    bool? minimizeToTrayOnClose,
    bool? sidebarCollapsed,
    int? maxHistoryEvents,
    KansoTrafficChartMode? trafficChartMode,
  }) {
    return KansoSettingsState(
      transportPreset: transportPreset ?? this.transportPreset,
      defaultRunMode: defaultRunMode ?? this.defaultRunMode,
      loopbackExempt: loopbackExempt ?? this.loopbackExempt,
      useTunMode: useTunMode ?? this.useTunMode,
      dnsMode: dnsMode ?? this.dnsMode,
      serveStale: serveStale ?? this.serveStale,
      ipv6Policy: ipv6Policy ?? this.ipv6Policy,
      cleanupOnExit: cleanupOnExit ?? this.cleanupOnExit,
      disableSmhnr: disableSmhnr ?? this.disableSmhnr,
      wfpKillSwitch: wfpKillSwitch ?? this.wfpKillSwitch,
      enforceTlsCertVerify: enforceTlsCertVerify ?? this.enforceTlsCertVerify,
      iosStrictAllNetworks: iosStrictAllNetworks ?? this.iosStrictAllNetworks,
      launchMinimized: launchMinimized ?? this.launchMinimized,
      gameBypassList: gameBypassList ?? this.gameBypassList,
      themeMode: themeMode ?? this.themeMode,
      accentPreset: accentPreset ?? this.accentPreset,
      glassMode: glassMode ?? this.glassMode,
      motionTier: motionTier ?? this.motionTier,
      hapticsEnabled: hapticsEnabled ?? this.hapticsEnabled,
      localeCode: localeCode ?? this.localeCode,
      captureAutoOffMinutes:
          captureAutoOffMinutes ?? this.captureAutoOffMinutes,
      pinningBypassEnabled: pinningBypassEnabled ?? this.pinningBypassEnabled,
      ruleSourceMirror: ruleSourceMirror ?? this.ruleSourceMirror,
      localMixedPort: localMixedPort ?? this.localMixedPort,
      allowLan: allowLan ?? this.allowLan,
      globalHotkey: globalHotkey ?? this.globalHotkey,
      minimizeToTrayOnClose:
          minimizeToTrayOnClose ?? this.minimizeToTrayOnClose,
      sidebarCollapsed: sidebarCollapsed ?? this.sidebarCollapsed,
      maxHistoryEvents: maxHistoryEvents ?? this.maxHistoryEvents,
      trafficChartMode: trafficChartMode ?? this.trafficChartMode,
    );
  }
}

/// Complete immutable app state — zero fabricated traffic, nodes, or fingerprints.
@immutable
class KansoAppState {
  const KansoAppState({
    this.onboardingCompleted = true,
    this.connectionState = KansoConnectionVisualState.disconnected,
    this.runMode = KansoRunMode.rule,
    this.rulePreset = KansoRulePreset.bypassCn,
    this.activeGen = 0,
    this.ruleCount = 0,
    this.activeConns = 0,
    this.activeConnList = const <KansoActiveConn>[],
    this.udpSessions = 0,
    this.memBytes,
    this.memAvailableBytes,
    this.upBps,
    this.downBps,
    this.peakUpBps = 0,
    this.peakDownBps = 0,
    this.totalUpBytes = 0,
    this.totalDownBytes = 0,
    this.todayTotalBytes,
    this.speedHistoryUp = const <double>[],
    this.speedHistoryDown = const <double>[],
    this.ipInfo,
    this.ipRefreshing = false,
    this.ipMasked = false,
    this.connectedSince,
    this.systemProxyEnabled = false,
    this.tunActive = false,
    this.isAdmin = false,
    this.liveTcpRttMs,
    this.liveTcpRttFailed = false,
    this.appRssBytes,
    this.serviceProbes = KansoTelemetryService.defaultTargets,
    this.dnsQueries = const <KansoDnsEvent>[],
    this.dnsTotalQueries = 0,
    this.dnsCacheHits = 0,
    this.droppedEvents = 0,
    this.kernelWorkers = 0,
    this.kernelMaxActiveConns = 0,
    this.kernelRelayBufBytes = 0,
    this.kernelDnsCacheCap = 0,
    this.kernelXrayRingCap = 0,
    this.localStoreBytes,
    this.hourlyBuckets = const <KansoHourlyBucket>[],
    this.appTrafficTotals = const <String, KansoTrafficRow>{},
    this.domainTrafficTotals = const <String, KansoTrafficRow>{},
    this.nodeTrafficTotals = const <String, KansoTrafficRow>{},
    this.isHotReloading = false,
    this.activeNodeName,
    this.activeNodeRttMs,
    this.nodes = const <KansoProxyNode>[],
    this.testingNodeHashes = const <String>{},
    this.groups = const <KansoProxyGroup>[],
    this.timelineEvents = const <KansoTimelineRow>[],
    this.overrideRules = const <KansoOverrideRuleItem>[],
    this.trafficReport,
    this.storageInfo,
    this.lastCompileBinPath,
    this.lastSimResult,
    this.lastImportWarnings = const <String>[],
    this.lastBannerMessage,
    this.captureActive = false,
    this.capabilities = defaultCapabilities,
    this.settings = const KansoSettingsState(),
    this.statsWindow = KansoStatsWindow.day,
    this.statsDimension = KansoStatsDimension.domain,
  });

  static const List<KansoCapability> defaultCapabilities = <KansoCapability>[
    KansoCapability(
      id: 'rule_simulator',
      supported: true,
      detail: 'Direct xo-router::evaluate() + What-If overlay',
    ),
    KansoCapability(
      id: 'stats_ranking',
      supported: true,
      detail: 'Private xo-stats.db hourly/daily Top-K rollups',
    ),
    KansoCapability(
      id: 'mitm',
      supported: true,
      detail: 'xo-module / xo-mitm / Xo Root CA / QuickJS-NG sandbox',
    ),
    KansoCapability(
      id: 'e2ee_sync',
      supported: false,
      phaseHint: 'Phase 8',
      detail: 'WebDAV/S3/R2 E2EE sync deferred to Phase 8',
    ),
    KansoCapability(
      id: 'tier2_protocols',
      supported: false,
      phaseHint: 'Phase 8',
      detail: 'VMess/TUIC v5/AnyTLS/WireGuard deferred to Phase 8',
    ),
  ];

  final bool onboardingCompleted;
  final KansoConnectionVisualState connectionState;
  final KansoRunMode runMode;
  final KansoRulePreset rulePreset;
  final int activeGen;
  final int ruleCount;
  final int activeConns;
  final List<KansoActiveConn> activeConnList;
  final int udpSessions;
  final int? memBytes;
  final int? memAvailableBytes;
  final int? upBps;
  final int? downBps;
  final int peakUpBps;
  final int peakDownBps;
  final int totalUpBytes;
  final int totalDownBytes;
  final int? todayTotalBytes;
  final List<double> speedHistoryUp;
  final List<double> speedHistoryDown;
  final KansoIpSnapshot? ipInfo;
  final bool ipRefreshing;
  final bool ipMasked;
  final DateTime? connectedSince;
  final bool systemProxyEnabled;
  final bool tunActive;
  final bool isAdmin;
  final int? liveTcpRttMs;
  final bool liveTcpRttFailed;
  final int? appRssBytes;
  final List<KansoServiceProbeResult> serviceProbes;
  final List<KansoDnsEvent> dnsQueries;
  final int dnsTotalQueries;
  final int dnsCacheHits;
  final int droppedEvents;
  final int kernelWorkers;
  final int kernelMaxActiveConns;
  final int kernelRelayBufBytes;
  final int kernelDnsCacheCap;
  final int kernelXrayRingCap;
  final int? localStoreBytes;
  final List<KansoHourlyBucket> hourlyBuckets;
  final Map<String, KansoTrafficRow> appTrafficTotals;
  final Map<String, KansoTrafficRow> domainTrafficTotals;
  final Map<String, KansoTrafficRow> nodeTrafficTotals;
  final bool isHotReloading;
  final String? activeNodeName;
  final int? activeNodeRttMs;
  final List<KansoProxyNode> nodes;
  final Set<String> testingNodeHashes;
  final List<KansoProxyGroup> groups;
  final List<KansoTimelineRow> timelineEvents;
  final List<KansoOverrideRuleItem> overrideRules;
  final KansoTrafficReport? trafficReport;
  final KansoStorageInfo? storageInfo;
  final String? lastCompileBinPath;
  final KansoSimResult? lastSimResult;
  final List<String> lastImportWarnings;
  final String? lastBannerMessage;
  final bool captureActive;
  final List<KansoCapability> capabilities;
  final KansoSettingsState settings;
  final KansoStatsWindow statsWindow;
  final KansoStatsDimension statsDimension;

  bool isSupported(String id) {
    for (final c in capabilities) {
      if (c.id == id) return c.supported;
    }
    return false;
  }

  String phaseHintOf(String id, {String fallback = '后续阶段'}) {
    for (final c in capabilities) {
      if (c.id == id && c.phaseHint != null) return c.phaseHint!;
    }
    return fallback;
  }

  KansoAppState copyWith({
    bool? onboardingCompleted,
    KansoConnectionVisualState? connectionState,
    KansoRunMode? runMode,
    KansoRulePreset? rulePreset,
    int? activeGen,
    int? ruleCount,
    int? activeConns,
    List<KansoActiveConn>? activeConnList,
    int? udpSessions,
    int? memBytes,
    bool clearMemBytes = false,
    int? memAvailableBytes,
    int? upBps,
    int? downBps,
    int? peakUpBps,
    int? peakDownBps,
    int? totalUpBytes,
    int? totalDownBytes,
    int? todayTotalBytes,
    List<double>? speedHistoryUp,
    List<double>? speedHistoryDown,
    KansoIpSnapshot? ipInfo,
    bool? ipRefreshing,
    bool? ipMasked,
    DateTime? connectedSince,
    bool clearConnectedSince = false,
    bool? systemProxyEnabled,
    bool? tunActive,
    bool? isAdmin,
    int? liveTcpRttMs,
    bool clearLiveTcpRtt = false,
    bool? liveTcpRttFailed,
    int? appRssBytes,
    List<KansoServiceProbeResult>? serviceProbes,
    List<KansoDnsEvent>? dnsQueries,
    int? dnsTotalQueries,
    int? dnsCacheHits,
    int? droppedEvents,
    int? kernelWorkers,
    int? kernelMaxActiveConns,
    int? kernelRelayBufBytes,
    int? kernelDnsCacheCap,
    int? kernelXrayRingCap,
    int? localStoreBytes,
    List<KansoHourlyBucket>? hourlyBuckets,
    Map<String, KansoTrafficRow>? appTrafficTotals,
    Map<String, KansoTrafficRow>? domainTrafficTotals,
    Map<String, KansoTrafficRow>? nodeTrafficTotals,
    bool? isHotReloading,
    String? activeNodeName,
    int? activeNodeRttMs,
    bool clearActiveNodeRtt = false,
    List<KansoProxyNode>? nodes,
    Set<String>? testingNodeHashes,
    List<KansoProxyGroup>? groups,
    List<KansoTimelineRow>? timelineEvents,
    List<KansoOverrideRuleItem>? overrideRules,
    KansoTrafficReport? trafficReport,
    KansoStorageInfo? storageInfo,
    String? lastCompileBinPath,
    KansoSimResult? lastSimResult,
    List<String>? lastImportWarnings,
    String? lastBannerMessage,
    bool clearBanner = false,
    bool? captureActive,
    List<KansoCapability>? capabilities,
    KansoSettingsState? settings,
    KansoStatsWindow? statsWindow,
    KansoStatsDimension? statsDimension,
  }) {
    return KansoAppState(
      onboardingCompleted: onboardingCompleted ?? this.onboardingCompleted,
      connectionState: connectionState ?? this.connectionState,
      runMode: runMode ?? this.runMode,
      rulePreset: rulePreset ?? this.rulePreset,
      activeGen: activeGen ?? this.activeGen,
      ruleCount: ruleCount ?? this.ruleCount,
      activeConns: activeConns ?? this.activeConns,
      activeConnList: activeConnList ?? this.activeConnList,
      udpSessions: udpSessions ?? this.udpSessions,
      memBytes: clearMemBytes ? null : (memBytes ?? this.memBytes),
      memAvailableBytes: memAvailableBytes ?? this.memAvailableBytes,
      upBps: upBps ?? this.upBps,
      downBps: downBps ?? this.downBps,
      peakUpBps: peakUpBps ?? this.peakUpBps,
      peakDownBps: peakDownBps ?? this.peakDownBps,
      totalUpBytes: totalUpBytes ?? this.totalUpBytes,
      totalDownBytes: totalDownBytes ?? this.totalDownBytes,
      todayTotalBytes: todayTotalBytes ?? this.todayTotalBytes,
      speedHistoryUp: speedHistoryUp ?? this.speedHistoryUp,
      speedHistoryDown: speedHistoryDown ?? this.speedHistoryDown,
      ipInfo: ipInfo ?? this.ipInfo,
      ipRefreshing: ipRefreshing ?? this.ipRefreshing,
      ipMasked: ipMasked ?? this.ipMasked,
      connectedSince: clearConnectedSince
          ? null
          : (connectedSince ?? this.connectedSince),
      systemProxyEnabled: systemProxyEnabled ?? this.systemProxyEnabled,
      tunActive: tunActive ?? this.tunActive,
      isAdmin: isAdmin ?? this.isAdmin,
      liveTcpRttMs:
          clearLiveTcpRtt ? null : (liveTcpRttMs ?? this.liveTcpRttMs),
      liveTcpRttFailed: liveTcpRttFailed ?? this.liveTcpRttFailed,
      appRssBytes: appRssBytes ?? this.appRssBytes,
      serviceProbes: serviceProbes ?? this.serviceProbes,
      dnsQueries: dnsQueries ?? this.dnsQueries,
      dnsTotalQueries: dnsTotalQueries ?? this.dnsTotalQueries,
      dnsCacheHits: dnsCacheHits ?? this.dnsCacheHits,
      droppedEvents: droppedEvents ?? this.droppedEvents,
      kernelWorkers: kernelWorkers ?? this.kernelWorkers,
      kernelMaxActiveConns: kernelMaxActiveConns ?? this.kernelMaxActiveConns,
      kernelRelayBufBytes: kernelRelayBufBytes ?? this.kernelRelayBufBytes,
      kernelDnsCacheCap: kernelDnsCacheCap ?? this.kernelDnsCacheCap,
      kernelXrayRingCap: kernelXrayRingCap ?? this.kernelXrayRingCap,
      localStoreBytes: localStoreBytes ?? this.localStoreBytes,
      hourlyBuckets: hourlyBuckets ?? this.hourlyBuckets,
      appTrafficTotals: appTrafficTotals ?? this.appTrafficTotals,
      domainTrafficTotals: domainTrafficTotals ?? this.domainTrafficTotals,
      nodeTrafficTotals: nodeTrafficTotals ?? this.nodeTrafficTotals,
      isHotReloading: isHotReloading ?? this.isHotReloading,
      activeNodeName: activeNodeName ?? this.activeNodeName,
      activeNodeRttMs:
          clearActiveNodeRtt ? null : (activeNodeRttMs ?? this.activeNodeRttMs),
      nodes: nodes ?? this.nodes,
      testingNodeHashes: testingNodeHashes ?? this.testingNodeHashes,
      groups: groups ?? this.groups,
      timelineEvents: timelineEvents ?? this.timelineEvents,
      overrideRules: overrideRules ?? this.overrideRules,
      trafficReport: trafficReport ?? this.trafficReport,
      storageInfo: storageInfo ?? this.storageInfo,
      lastCompileBinPath: lastCompileBinPath ?? this.lastCompileBinPath,
      lastSimResult: lastSimResult ?? this.lastSimResult,
      lastImportWarnings: lastImportWarnings ?? this.lastImportWarnings,
      lastBannerMessage:
          clearBanner ? null : (lastBannerMessage ?? this.lastBannerMessage),
      captureActive: captureActive ?? this.captureActive,
      capabilities: capabilities ?? this.capabilities,
      settings: settings ?? this.settings,
      statsWindow: statsWindow ?? this.statsWindow,
      statsDimension: statsDimension ?? this.statsDimension,
    );
  }
}

/// Format bytes concisely using SI decimal units (base 1000: B / KB / MB / GB / TB)
/// without inventing values when null.
String formatKansoBytes(int? bytes) {
  if (bytes == null) return '—';
  if (bytes < 0) return '0 B';
  if (bytes < 1000) return '$bytes B';
  if (bytes < 1000 * 1000) return '${(bytes / 1000).toStringAsFixed(1)} KB';
  if (bytes < 1000 * 1000 * 1000) {
    return '${(bytes / (1000 * 1000)).toStringAsFixed(1)} MB';
  }
  if (bytes < 1000 * 1000 * 1000 * 1000) {
    return '${(bytes / (1000 * 1000 * 1000)).toStringAsFixed(2)} GB';
  }
  return '${(bytes / (1000 * 1000 * 1000 * 1000)).toStringAsFixed(2)} TB';
}

/// Format throughput (input in bytes/sec) as SI decimal bits/sec
/// (`bps` / `Kbps` / `Mbps` / `Gbps`, base 1000) without inventing values when null.
String formatKansoRate(int? bytesPerSec) {
  if (bytesPerSec == null) return '—';
  if (bytesPerSec <= 0) return '0 bps';
  final bits = bytesPerSec * 8;
  if (bits < 1000) return '$bits bps';
  if (bits < 1000 * 1000) return '${(bits / 1000).toStringAsFixed(1)} Kbps';
  if (bits < 1000 * 1000 * 1000) {
    return '${(bits / (1000 * 1000)).toStringAsFixed(1)} Mbps';
  }
  return '${(bits / (1000 * 1000 * 1000)).toStringAsFixed(2)} Gbps';
}
