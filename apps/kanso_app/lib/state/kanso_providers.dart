import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../app/kanso_platform_bridge.dart';
import '../design/kanso_design.dart';
import 'kanso_ip_info.dart';
import 'kanso_local_store.dart';
import 'kanso_models.dart';
import 'kanso_service_probe.dart';
import 'kanso_windows_tun.dart';

/// Real-time counters, live connections, DNS events, and hourly buckets read from `XoEngine`.
class KansoLiveTelemetrySnapshot {
  const KansoLiveTelemetrySnapshot({
    this.running = false,
    this.httpPort = 0,
    this.socksPort = 0,
    this.activeNodeName,
    this.compileGen = 0,
    this.ruleCount = 0,
    this.bytesUp = 0,
    this.bytesDown = 0,
    this.totalConns = 0,
    this.activeConns = 0,
    this.dnsTotalQueries = 0,
    this.dnsCacheHits = 0,
    this.droppedEvents = 0,
    this.workerThreads = 0,
    this.maxActiveConns = 0,
    this.relayBufBytes = 0,
    this.dnsCacheCap = 0,
    this.xrayRingCap = 0,
    this.activeConnList = const <KansoActiveConn>[],
    this.recentEvents = const <KansoTimelineRow>[],
    this.recentDns = const <KansoDnsEvent>[],
    this.hourlyBuckets = const <KansoHourlyBucket>[],
  });

  final bool running;
  final int httpPort;
  final int socksPort;
  final String? activeNodeName;
  final int compileGen;
  final int ruleCount;
  final int bytesUp;
  final int bytesDown;
  final int totalConns;
  final int activeConns;
  final int dnsTotalQueries;
  final int dnsCacheHits;
  final int droppedEvents;
  final int workerThreads;
  final int maxActiveConns;
  final int relayBufBytes;
  final int dnsCacheCap;
  final int xrayRingCap;
  final List<KansoActiveConn> activeConnList;
  final List<KansoTimelineRow> recentEvents;
  final List<KansoDnsEvent> recentDns;
  final List<KansoHourlyBucket> hourlyBuckets;
}

/// Backend adapter contract decoupling UI/providers from the generated FRB module
/// (allowing clean widget tests without requiring the native DLL to be loaded).
abstract class KansoCoreBridge {
  bool get isReady;
  Future<List<KansoCapability>> fetchCapabilities();
  Future<({
    String detectedFormat,
    List<KansoProxyNode> nodes,
    List<KansoProxyGroup> groups,
    int ruleCount,
    List<String> warnings,
  })> importSubscriptionText(String raw);
  Future<KansoProxyNode> validateNodeJson(String nodeJson);
  Future<KansoNodeProbeResult> probeNode({
    required String nodeJson,
    required bool measureSpeed,
    int timeoutMs = 10000,
  });
  Future<({
    int httpPort,
    int socksPort,
    int compileGen,
    int ruleCount,
    String nodeName,
    String protocol,
    String encryption,
    String security,
    String transport,
    List<String> warnings,
  })> startProxy({
    required String nodeJson,
    required String runMode,
    String rulePreset = 'bypass-cn',
    List<String> overrideRules = const <String>[],
    required int httpPort,
    required int socksPort,
    required bool allowLan,
  });
  Future<({
    int compileGen,
    int ruleCount,
    String nodeName,
    List<String> warnings,
  })> hotReloadProxy({
    required String nodeJson,
    required String runMode,
    required String rulePreset,
    required List<String> overrideRules,
  });
  Future<void> stopProxy();
  KansoLiveTelemetrySnapshot getProxyTelemetry();
  Future<void> applySystemProxy({
    required bool enable,
    required String server,
    String bypassList =
        'localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>',
  });
  Future<KansoSimResult> simulateRule({
    required String runtimeBinPath,
    required String host,
    String? dstIp,
    required int dstPort,
    required String network,
    required String platform,
    String? processName,
    required List<String> overlayRules,
  });
}

/// Default bridge reported when native `xo-ctl` FRB runtime is not yet bound.
/// Never invents fake nodes, traffic, or simulation hits.
class KansoUnboundBridge implements KansoCoreBridge {
  const KansoUnboundBridge();

  @override
  bool get isReady => false;

  @override
  Future<List<KansoCapability>> fetchCapabilities() async {
    return KansoAppState.defaultCapabilities;
  }

  @override
  Future<({
    String detectedFormat,
    List<KansoProxyNode> nodes,
    List<KansoProxyGroup> groups,
    int ruleCount,
    List<String> warnings,
  })> importSubscriptionText(String raw) async {
    throw StateError('核心服务尚未连接，请确认同目录 xo_ctl.dll 完整后重启应用');
  }

  @override
  Future<KansoProxyNode> validateNodeJson(String nodeJson) async {
    throw StateError('核心服务尚未连接，无法校验节点配置');
  }

  @override
  Future<KansoNodeProbeResult> probeNode({
    required String nodeJson,
    required bool measureSpeed,
    int timeoutMs = 10000,
  }) async {
    return const KansoNodeProbeResult(
      ok: false,
      error: '核心服务尚未连接，无法执行节点测速',
    );
  }

  @override
  Future<({
    int httpPort,
    int socksPort,
    int compileGen,
    int ruleCount,
    String nodeName,
    String protocol,
    String encryption,
    String security,
    String transport,
    List<String> warnings,
  })> startProxy({
    required String nodeJson,
    required String runMode,
    String rulePreset = 'bypass-cn',
    List<String> overrideRules = const <String>[],
    required int httpPort,
    required int socksPort,
    required bool allowLan,
  }) async {
    throw StateError('核心服务尚未连接，无法启动代理内核');
  }

  @override
  Future<({
    int compileGen,
    int ruleCount,
    String nodeName,
    List<String> warnings,
  })> hotReloadProxy({
    required String nodeJson,
    required String runMode,
    required String rulePreset,
    required List<String> overrideRules,
  }) async {
    throw StateError('核心服务尚未连接，无法热重载');
  }

  @override
  Future<void> stopProxy() async {}

  @override
  KansoLiveTelemetrySnapshot getProxyTelemetry() =>
      const KansoLiveTelemetrySnapshot();

  @override
  Future<void> applySystemProxy({
    required bool enable,
    required String server,
    String bypassList =
        'localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>',
  }) async {}

  @override
  Future<KansoSimResult> simulateRule({
    required String runtimeBinPath,
    required String host,
    String? dstIp,
    required int dstPort,
    required String network,
    required String platform,
    String? processName,
    required List<String> overlayRules,
  }) async {
    throw StateError('核心服务尚未连接，无法调用规则求值器');
  }
}

final kansoBridgeProvider = Provider<KansoCoreBridge>(
  (ref) => const KansoUnboundBridge(),
);

final kansoLocalStoreProvider = Provider<KansoLocalStore>(
  (ref) => const KansoNoopLocalStore(),
);

/// Set to `true` when Windows relaunches Kanso elevated with `--enable-tun`.
final kansoAutoEnableTunProvider = Provider<bool>((ref) => false);

class KansoAppNotifier extends Notifier<KansoAppState> {
  Timer? _telemetryTimer;
  Timer? _liveLatencyTimer;
  bool _liveLatencyInFlight = false;
  bool _disposed = false;
  int _lastSessionUp = 0;
  int _lastSessionDown = 0;
  int _clearedRequestCutoffEventId = 0;
  int _baseUpBytes = 0;
  int _baseDownBytes = 0;
  int _baseDnsTotal = 0;
  int _baseDnsHits = 0;
  List<KansoTimelineRow> _baseEvents = const <KansoTimelineRow>[];
  List<KansoDnsEvent> _baseDnsEvents = const <KansoDnsEvent>[];
  List<KansoHourlyBucket> _baseHourly = const <KansoHourlyBucket>[];
  final Map<int, KansoHourlyBucket> _sessionHourlyLive =
      <int, KansoHourlyBucket>{};
  final Map<int, ({int up, int down})> _connAccounted =
      <int, ({int up, int down})>{};
  int _lastLedgerClosedEventId = 0;
  int _tickSincePersist = 0;
  bool _dirtyTelemetry = false;

  @override
  KansoAppState build() {
    _disposed = false;
    ref.onDispose(() {
      _disposed = true;
      _telemetryTimer?.cancel();
      _liveLatencyTimer?.cancel();
    });
    final isTestEnv = !kIsWeb && Platform.environment.containsKey('FLUTTER_TEST');
    if (!kIsWeb && !isTestEnv) {
      _startLiveLatencyPolling();
      if (Platform.isWindows) {
        final autoTun = ref.read(kansoAutoEnableTunProvider);
        unawaited(_initWindowsElevationState(autoEnableTun: autoTun));
      }
    }
    final store = ref.read(kansoLocalStoreProvider);
    final snap = store.initialSnapshot;
    if (snap == null) return const KansoAppState();
    final settings = snap.settings ?? const KansoSettingsState();
    KansoHaptics.enabled = settings.hapticsEnabled;
    final now = DateTime.now();
    final todayStartHour =
        DateTime(now.year, now.month, now.day).millisecondsSinceEpoch ~/
            3600000;
    final restoredTodayBytes = snap.hourlyBuckets
        .where((h) => h.hourBucket >= todayStartHour)
        .fold<int>(0, (sum, h) => sum + h.bytesUp + h.bytesDown);
    final restoredActiveName = snap.activeNodeName ??
        (snap.nodes.isNotEmpty ? snap.nodes.first.displayName : null);
    int? restoredActiveRtt;
    if (restoredActiveName != null) {
      for (final n in snap.nodes) {
        if (n.displayName == restoredActiveName &&
            !n.isError &&
            n.rttMs != null) {
          restoredActiveRtt = n.rttMs;
          break;
        }
      }
    }
    return KansoAppState(
      onboardingCompleted: snap.onboardingCompleted ?? true,
      runMode: snap.runMode ?? settings.defaultRunMode,
      rulePreset: snap.rulePreset ?? KansoRulePreset.bypassCn,
      activeNodeName: restoredActiveName,
      activeNodeRttMs: restoredActiveRtt,
      nodes: snap.nodes,
      groups: snap.groups,
      overrideRules: snap.overrideRules,
      settings: settings,
      totalUpBytes: snap.totalUpBytes,
      totalDownBytes: snap.totalDownBytes,
      todayTotalBytes: restoredTodayBytes,
      peakUpBps: snap.peakUpBps,
      peakDownBps: snap.peakDownBps,
      dnsTotalQueries: snap.dnsTotalQueries,
      dnsCacheHits: snap.dnsCacheHits,
      timelineEvents: snap.timelineEvents,
      dnsQueries: snap.dnsQueries,
      hourlyBuckets: snap.hourlyBuckets,
      appTrafficTotals: snap.appTrafficTotals,
      domainTrafficTotals: snap.domainTrafficTotals,
      nodeTrafficTotals: snap.nodeTrafficTotals,
      localStoreBytes: store.storedBytes,
    );
  }

  void _persist() {
    final store = ref.read(kansoLocalStoreProvider);
    _dirtyTelemetry = false;
    _tickSincePersist = 0;
    unawaited(
      store.save(
        KansoPersistedSnapshot(
          onboardingCompleted: state.onboardingCompleted,
          runMode: state.runMode,
          rulePreset: state.rulePreset,
          activeNodeName: state.activeNodeName,
          nodes: state.nodes,
          groups: state.groups,
          overrideRules: state.overrideRules,
          settings: state.settings,
          totalUpBytes: state.totalUpBytes,
          totalDownBytes: state.totalDownBytes,
          peakUpBps: state.peakUpBps,
          peakDownBps: state.peakDownBps,
          dnsTotalQueries: state.dnsTotalQueries,
          dnsCacheHits: state.dnsCacheHits,
          timelineEvents: state.timelineEvents,
          dnsQueries: state.dnsQueries,
          hourlyBuckets: state.hourlyBuckets,
          appTrafficTotals: state.appTrafficTotals,
          domainTrafficTotals: state.domainTrafficTotals,
          nodeTrafficTotals: state.nodeTrafficTotals,
        ),
      ),
    );
    final bytes = store.storedBytes;
    if (bytes != null && bytes != state.localStoreBytes) {
      state = state.copyWith(localStoreBytes: bytes);
    }
  }

  /// Clear ONLY recent request logs (`timelineEvents`), preserving cumulative
  /// traffic totals, peak rates, hourly buckets, DNS queries, nodes, and settings.
  void clearRecentRequestsOnly() {
    final bridge = ref.read(kansoBridgeProvider);
    var maxId = _clearedRequestCutoffEventId;
    if (state.connectionState == KansoConnectionVisualState.connected &&
        bridge.isReady) {
      final t = bridge.getProxyTelemetry();
      for (final e in t.recentEvents) {
        if (e.eventId > maxId) maxId = e.eventId;
      }
    }
    for (final e in state.timelineEvents) {
      if (e.eventId > maxId) maxId = e.eventId;
    }
    _clearedRequestCutoffEventId = maxId;
    _baseEvents = const <KansoTimelineRow>[];
    state = state.copyWith(timelineEvents: const <KansoTimelineRow>[]);
    _persist();
  }

  /// Clear persisted traffic totals, peaks, recent requests, DNS history, and hourly buckets.
  void clearHistory() {
    final bridge = ref.read(kansoBridgeProvider);
    if (state.connectionState == KansoConnectionVisualState.connected &&
        bridge.isReady) {
      final t = bridge.getProxyTelemetry();
      _baseUpBytes = -t.bytesUp;
      _baseDownBytes = -t.bytesDown;
      _baseDnsTotal = -t.dnsTotalQueries;
      _baseDnsHits = -t.dnsCacheHits;
      _lastSessionUp = t.bytesUp;
      _lastSessionDown = t.bytesDown;
      var maxId = _clearedRequestCutoffEventId;
      for (final e in t.recentEvents) {
        if (e.eventId > maxId) maxId = e.eventId;
      }
      _clearedRequestCutoffEventId = maxId;
    } else {
      _baseUpBytes = 0;
      _baseDownBytes = 0;
      _baseDnsTotal = 0;
      _baseDnsHits = 0;
      _lastSessionUp = 0;
      _lastSessionDown = 0;
      _clearedRequestCutoffEventId = 0;
    }
    _baseEvents = const <KansoTimelineRow>[];
    _baseDnsEvents = const <KansoDnsEvent>[];
    _baseHourly = const <KansoHourlyBucket>[];
    _sessionHourlyLive.clear();
    _connAccounted.clear();
    _lastLedgerClosedEventId = _clearedRequestCutoffEventId;
    state = state.copyWith(
      totalUpBytes: 0,
      totalDownBytes: 0,
      todayTotalBytes: 0,
      peakUpBps: 0,
      peakDownBps: 0,
      dnsTotalQueries: 0,
      dnsCacheHits: 0,
      timelineEvents: const <KansoTimelineRow>[],
      dnsQueries: const <KansoDnsEvent>[],
      hourlyBuckets: const <KansoHourlyBucket>[],
      appTrafficTotals: const <String, KansoTrafficRow>{},
      domainTrafficTotals: const <String, KansoTrafficRow>{},
      nodeTrafficTotals: const <String, KansoTrafficRow>{},
    );
    _persist();
  }

  KansoProxyNode? get activeNode {
    if (state.nodes.isEmpty) return null;
    if (state.activeNodeName != null) {
      for (final n in state.nodes) {
        if (n.displayName == state.activeNodeName) return n;
      }
    }
    return state.nodes.first;
  }

  void completeOnboarding() {
    state = state.copyWith(onboardingCompleted: true);
    _persist();
  }

  String _presetWire(KansoRulePreset preset) => switch (preset) {
        KansoRulePreset.bypassCn => 'bypass-cn',
        KansoRulePreset.allowlist => 'allowlist',
        KansoRulePreset.upstream => 'upstream',
        KansoRulePreset.purifyOnly => 'purify-only',
      };

  List<String> _overrideLines() =>
      state.overrideRules.map((r) => r.ruleText).toList(growable: false);

  Future<void> _initWindowsElevationState({required bool autoEnableTun}) async {
    final admin = await KansoWindowsTunManager.isRunningAsAdmin();
    if (_disposed) return;
    state = state.copyWith(isAdmin: admin);
    if (autoEnableTun && admin) {
      // Automatically connect & bring up Wintun after UAC restart.
      await Future<void>.delayed(const Duration(milliseconds: 250));
      if (_disposed) return;
      final err = await toggleTunMode(true);
      if (_disposed) return;
      if (err != null) {
        state = state.copyWith(lastBannerMessage: err);
      }
    }
  }

  /// Real-time 1-second lightweight TCP latency monitor (zero HTTP payload waste,
  /// strictly non-overlapping via `_liveLatencyInFlight`).
  void _startLiveLatencyPolling() {
    _liveLatencyTimer?.cancel();
    _liveLatencyTimer = Timer.periodic(const Duration(seconds: 1), (_) {
      if (_disposed) return;
      unawaited(probeLiveTcpLatency());
    });
    unawaited(probeLiveTcpLatency());
  }

  /// Measure a single real TCP SYN-ACK RTT (ms) to the active proxy server when
  /// connected (non-Direct) or to domestic direct endpoint (`223.5.5.5:443`)
  /// when disconnected/Direct.
  Future<void> probeLiveTcpLatency() async {
    if (_disposed || _liveLatencyInFlight || kIsWeb) return;
    _liveLatencyInFlight = true;
    try {
      final connected =
          state.connectionState == KansoConnectionVisualState.connected;
      final node = activeNode;
      final String host;
      final int port;
      final bool measuringProxyNode;
      if (connected &&
          state.runMode != KansoRunMode.direct &&
          node != null &&
          node.server.trim().isNotEmpty &&
          node.port > 0) {
        host = node.server.trim();
        port = node.port;
        measuringProxyNode = true;
      } else {
        host = '223.5.5.5';
        port = 443;
        measuringProxyNode = false;
      }

      final sw = Stopwatch()..start();
      Socket? sock;
      try {
        sock = await Socket.connect(
          host,
          port,
          timeout: const Duration(milliseconds: 2500),
        );
        sw.stop();
        final rtt = sw.elapsedMilliseconds.clamp(1, 9999);
        if (_disposed) return;
        state = state.copyWith(
          liveTcpRttMs: rtt,
          liveTcpRttFailed: false,
          activeNodeRttMs: measuringProxyNode ? rtt : state.activeNodeRttMs,
        );
      } catch (_) {
        if (_disposed) return;
        state = state.copyWith(liveTcpRttFailed: true);
      } finally {
        try {
          sock?.destroy();
        } catch (_) {}
      }
    } finally {
      _liveLatencyInFlight = false;
    }
  }

  Future<void> setRunMode(KansoRunMode mode) async {
    state = state.copyWith(runMode: mode);
    _persist();
    if (state.connectionState == KansoConnectionVisualState.connected) {
      await triggerHotReload();
      final bridge = ref.read(kansoBridgeProvider);
      if (!kIsWeb && Platform.isWindows && bridge.isReady) {
        // Switching to Global mode while connected ensures Windows System Proxy
        // is actively enabled and freshly broadcast to Electron/Chromium/WinHTTP.
        final shouldApplyProxy =
            state.systemProxyEnabled || mode == KansoRunMode.global;
        if (shouldApplyProxy && mode != KansoRunMode.direct) {
          try {
            await bridge.applySystemProxy(
              enable: true,
              server: '127.0.0.1:${state.settings.localMixedPort}',
            );
            if (!state.systemProxyEnabled) {
              state = state.copyWith(systemProxyEnabled: true);
            }
          } catch (_) {}
        }
        if (state.tunActive) {
          final sharedDir = await _resolveWindowsSharedDir();
          if (sharedDir != null) {
            final res = await KansoWindowsTunManager.startHelperTun(
              sharedDir: sharedDir,
              mode: _modeWire(mode),
            );
            if (!res.ok) {
              state = state.copyWith(
                tunActive: false,
                lastBannerMessage: res.error,
              );
            }
          }
        }
      }
      if (!kIsWeb && !Platform.environment.containsKey('FLUTTER_TEST')) {
        unawaited(probeLiveTcpLatency());
      }
    }
  }

  Future<void> setRulePreset(KansoRulePreset preset) async {
    state = state.copyWith(rulePreset: preset);
    _persist();
    if (state.connectionState == KansoConnectionVisualState.connected) {
      await triggerHotReload();
    }
  }

  String _modeWire(KansoRunMode mode) => switch (mode) {
        KansoRunMode.rule => 'rule',
        KansoRunMode.global => 'global',
        KansoRunMode.direct => 'direct',
      };

  Future<void> toggleConnection() async {
    if (state.connectionState == KansoConnectionVisualState.connected ||
        state.connectionState == KansoConnectionVisualState.connecting) {
      await stopProxyAndRestore();
      return;
    }

    final node = activeNode;
    if (node == null) {
      state = state.copyWith(
        connectionState: KansoConnectionVisualState.error,
        lastBannerMessage: '尚未导入任何可用节点。请先前往「节点」导入订阅或添加节点。',
      );
      return;
    }
    if (node.nodeJson.isEmpty) {
      state = state.copyWith(
        connectionState: KansoConnectionVisualState.error,
        lastBannerMessage: '当前节点缺少完整配置数据，请重新导入订阅。',
      );
      return;
    }

    final bridge = ref.read(kansoBridgeProvider);
    state = state.copyWith(
      connectionState: KansoConnectionVisualState.connecting,
      clearBanner: true,
    );

    if (!kIsWeb && Platform.isIOS) {
      final perm = await KansoPlatformBridge.requestIosVpnPermission();
      if (!perm.granted) {
        state = state.copyWith(
          connectionState: KansoConnectionVisualState.error,
          lastBannerMessage:
              '需要授予 iOS VPN 权限才能代理流量${perm.error != null ? '（${perm.error}）' : ''}，请在系统弹窗点击「允许」',
        );
        return;
      }
    }

    final httpPort = state.settings.localMixedPort;
    final socksPort = httpPort + 1;
    final sanitizedJson = node.sanitizedNodeJson(
      enforceTlsCertVerify: state.settings.enforceTlsCertVerify,
    );
    try {
      final started = await bridge.startProxy(
        nodeJson: sanitizedJson,
        runMode: _modeWire(state.runMode),
        rulePreset: _presetWire(state.rulePreset),
        overrideRules: _overrideLines(),
        httpPort: httpPort,
        socksPort: socksPort,
        allowLan: state.settings.allowLan,
      );

      var sysProxyOn = state.systemProxyEnabled;
      if (!kIsWeb && Platform.isWindows && bridge.isReady) {
        unawaited(_syncActiveNodeToSharedDir(sanitizedJson));
        await bridge.applySystemProxy(
          enable: true,
          server: '127.0.0.1:${started.httpPort}',
        );
        sysProxyOn = true;
      } else if (!kIsWeb && Platform.isIOS) {
        final modeIdx = switch (state.runMode) {
          KansoRunMode.rule => 0,
          KansoRunMode.global => 1,
          KansoRunMode.direct => 2,
        };
        final vpnRes = await KansoPlatformBridge.startIosVpnTunnel(
          sharedDir: state.storageInfo?.sharedExchangeDir ?? '',
          nodeJson: sanitizedJson,
          runMode: modeIdx,
          enableIpv6:
              state.settings.ipv6Policy != KansoIpv6Policy.ipv4OnlyBlockV6,
          includeAllNetworks: state.settings.iosStrictAllNetworks,
        );
        if (!vpnRes.ok) {
          try {
            await bridge.stopProxy();
          } catch (_) {}
          state = state.copyWith(
            connectionState: KansoConnectionVisualState.error,
            systemProxyEnabled: false,
            clearConnectedSince: true,
            lastBannerMessage:
                'iOS VPN 隧道未启动：${vpnRes.error ?? 'KansoTunnel 未能建立系统 VPN 连接'}',
          );
          return;
        }
        unawaited(
          KansoPlatformBridge.showIosNotification(
            title: 'Kanso VPN 已连接',
            body: '当前出站：${started.nodeName}',
          ),
        );
      }

      _baseUpBytes = state.totalUpBytes;
      _baseDownBytes = state.totalDownBytes;
      _baseDnsTotal = state.dnsTotalQueries;
      _baseDnsHits = state.dnsCacheHits;
      _baseEvents = state.timelineEvents;
      _baseDnsEvents = state.dnsQueries;
      _baseHourly = state.hourlyBuckets;
      _sessionHourlyLive.clear();
      _connAccounted.clear();
      _lastLedgerClosedEventId = 0;
      _lastSessionUp = 0;
      _lastSessionDown = 0;
      _clearedRequestCutoffEventId = 0;
      _startTelemetryPolling();
      state = state.copyWith(
        connectionState: KansoConnectionVisualState.connected,
        activeNodeName: started.nodeName,
        activeGen: started.compileGen,
        ruleCount: started.ruleCount,
        connectedSince: DateTime.now(),
        systemProxyEnabled: sysProxyOn,
        lastImportWarnings: started.warnings,
        clearBanner: true,
      );
      if (!kIsWeb && !Platform.environment.containsKey('FLUTTER_TEST')) {
        unawaited(_refreshIpThenServices(proxyPortOverride: started.httpPort));
        if (node.nodeJson.isNotEmpty) {
          unawaited(probeNode(node, measureSpeed: false));
        }
      }
    } catch (e) {
      final msg = e is StateError ? e.message : e.toString();
      try {
        await bridge.stopProxy();
      } catch (_) {}
      if (!kIsWeb && Platform.isWindows && bridge.isReady) {
        try {
          await bridge.applySystemProxy(enable: false, server: '');
        } catch (_) {}
      }
      state = state.copyWith(
        connectionState: KansoConnectionVisualState.error,
        systemProxyEnabled: false,
        clearConnectedSince: true,
        lastBannerMessage: '启动代理失败：$msg',
      );
    }
  }

  /// Zero-downtime `ArcSwap` hot reload of active node, mode, rule preset, and overrides.
  /// Returns a toast-ready error message on failure, or `null` on success.
  Future<String?> triggerHotReload() async {
    final node = activeNode;
    if (node == null || node.nodeJson.isEmpty) {
      return '当前无可用节点可重载';
    }
    final bridge = ref.read(kansoBridgeProvider);
    if (!bridge.isReady ||
        state.connectionState != KansoConnectionVisualState.connected) {
      return null;
    }
    state = state.copyWith(isHotReloading: true);
    final sanitizedJson = node.sanitizedNodeJson(
      enforceTlsCertVerify: state.settings.enforceTlsCertVerify,
    );
    try {
      final res = await bridge.hotReloadProxy(
        nodeJson: sanitizedJson,
        runMode: _modeWire(state.runMode),
        rulePreset: _presetWire(state.rulePreset),
        overrideRules: _overrideLines(),
      );
      if (!kIsWeb && Platform.isWindows) {
        await _syncActiveNodeToSharedDir(sanitizedJson);
      }
      state = state.copyWith(
        isHotReloading: false,
        activeGen: res.compileGen,
        ruleCount: res.ruleCount,
        activeNodeName: res.nodeName,
        lastImportWarnings: res.warnings,
        clearBanner: true,
      );
      if (!kIsWeb && Platform.isIOS) {
        final modeIdx = switch (state.runMode) {
          KansoRunMode.rule => 0,
          KansoRunMode.global => 1,
          KansoRunMode.direct => 2,
        };
        unawaited(
          KansoPlatformBridge.startIosVpnTunnel(
            sharedDir: state.storageInfo?.sharedExchangeDir ?? '',
            nodeJson: node.sanitizedNodeJson(
              enforceTlsCertVerify: state.settings.enforceTlsCertVerify,
            ),
            runMode: modeIdx,
            enableIpv6:
                state.settings.ipv6Policy != KansoIpv6Policy.ipv4OnlyBlockV6,
            includeAllNetworks: state.settings.iosStrictAllNetworks,
          ),
        );
      }
      if (!kIsWeb && !Platform.environment.containsKey('FLUTTER_TEST')) {
        final effectivePort = state.runMode == KansoRunMode.direct
            ? 0
            : state.settings.localMixedPort;
        unawaited(_refreshIpThenServices(proxyPortOverride: effectivePort));
      }
      return null;
    } catch (_) {
      state = state.copyWith(isHotReloading: false);
      await _restartWithActiveNode();
      return state.lastBannerMessage;
    }
  }

  Future<void> _restartWithActiveNode() async {
    final node = activeNode;
    if (node == null || node.nodeJson.isEmpty) return;
    final bridge = ref.read(kansoBridgeProvider);
    final httpPort = state.settings.localMixedPort;
    final sanitizedJson = node.sanitizedNodeJson(
      enforceTlsCertVerify: state.settings.enforceTlsCertVerify,
    );
    try {
      final started = await bridge.startProxy(
        nodeJson: sanitizedJson,
        runMode: _modeWire(state.runMode),
        rulePreset: _presetWire(state.rulePreset),
        overrideRules: _overrideLines(),
        httpPort: httpPort,
        socksPort: httpPort + 1,
        allowLan: state.settings.allowLan,
      );
      if (!kIsWeb && Platform.isWindows) {
        unawaited(_syncActiveNodeToSharedDir(sanitizedJson));
      }
      state = state.copyWith(
        activeGen: started.compileGen,
        ruleCount: started.ruleCount,
        clearBanner: true,
      );
      if (!kIsWeb && !Platform.environment.containsKey('FLUTTER_TEST')) {
        unawaited(refreshIpInfo(proxyPortOverride: httpPort));
        unawaited(probeServices(proxyPortOverride: httpPort));
      }
    } catch (e) {
      final msg = e is StateError ? e.message : e.toString();
      state = state.copyWith(
        connectionState: KansoConnectionVisualState.error,
        lastBannerMessage: '重启代理失败：$msg',
      );
    }
  }

  Future<String?> _resolveWindowsSharedDir() async {
    final existing = state.storageInfo?.sharedExchangeDir;
    if (existing != null && existing.isNotEmpty) return existing;
    if (kIsWeb || !Platform.isWindows) return null;
    final appData = Platform.environment['APPDATA'];
    if (appData != null && appData.isNotEmpty) {
      return '$appData${Platform.pathSeparator}com.kanso.app${Platform.pathSeparator}kanso_app${Platform.pathSeparator}shared_exchange';
    }
    return null;
  }

  Future<void> _syncActiveNodeToSharedDir(String? sanitizedNodeJson) async {
    if (kIsWeb || !Platform.isWindows) return;
    final dirPath = await _resolveWindowsSharedDir();
    if (dirPath == null || dirPath.isEmpty) return;
    try {
      final dir = Directory(dirPath);
      final target = File('$dirPath${Platform.pathSeparator}xo-active-node.json');
      if (sanitizedNodeJson == null || sanitizedNodeJson.isEmpty) {
        if (await target.exists()) {
          await target.delete();
        }
        return;
      }
      if (!await dir.exists()) {
        await dir.create(recursive: true);
      }
      final tmp = File(
        '$dirPath${Platform.pathSeparator}xo-active-node.json.tmp',
      );
      await tmp.writeAsString(sanitizedNodeJson, flush: true);
      await tmp.rename(target.path);
    } catch (_) {
      // Non-fatal: system proxy remains active even if shared exchange dir is read-only.
    }
  }

  Future<void> stopProxyAndRestore() async {
    _telemetryTimer?.cancel();
    _telemetryTimer = null;
    final bridge = ref.read(kansoBridgeProvider);
    if (!kIsWeb && Platform.isWindows && state.tunActive) {
      final sharedDir = await _resolveWindowsSharedDir();
      await KansoWindowsTunManager.stopHelperTun(sharedDir: sharedDir);
    }
    await bridge.stopProxy();
    if (!kIsWeb && Platform.isWindows && bridge.isReady) {
      unawaited(_syncActiveNodeToSharedDir(null));
      try {
        await bridge.applySystemProxy(enable: false, server: '');
      } catch (_) {}
    } else if (!kIsWeb && Platform.isIOS) {
      await KansoPlatformBridge.stopIosVpnTunnel();
    }
    state = state.copyWith(
      connectionState: KansoConnectionVisualState.disconnected,
      systemProxyEnabled: false,
      tunActive: false,
      upBps: 0,
      downBps: 0,
      activeConns: 0,
      activeConnList: const <KansoActiveConn>[],
      isHotReloading: false,
      clearConnectedSince: true,
      clearMemBytes: true,
    );
    _persist();
    if (!kIsWeb && !Platform.environment.containsKey('FLUTTER_TEST')) {
      unawaited(refreshIpInfo(proxyPortOverride: 0));
      unawaited(probeServices(proxyPortOverride: 0));
    }
  }

  List<KansoHourlyBucket> _mergeHourlyBuckets(
    List<KansoHourlyBucket> base,
    List<KansoHourlyBucket> session,
  ) {
    final map = <int, KansoHourlyBucket>{};
    for (final h in base) {
      map[h.hourBucket] = h;
    }
    for (final s in session) {
      final prev = map[s.hourBucket];
      if (prev == null) {
        map[s.hourBucket] = s;
      } else {
        map[s.hourBucket] = KansoHourlyBucket(
          hourBucket: s.hourBucket,
          bytesUp: prev.bytesUp + s.bytesUp,
          bytesDown: prev.bytesDown + s.bytesDown,
          connCount: prev.connCount + s.connCount,
          blockedCount: prev.blockedCount + s.blockedCount,
        );
      }
    }
    final sorted = map.values.toList()
      ..sort((a, b) => a.hourBucket.compareTo(b.hourBucket));
    return sorted.length > 720 ? sorted.sublist(sorted.length - 720) : sorted;
  }

  void _startTelemetryPolling() {
    _telemetryTimer?.cancel();
    _telemetryTimer = Timer.periodic(const Duration(seconds: 1), (_) {
      final bridge = ref.read(kansoBridgeProvider);
      if (!bridge.isReady) return;
      final t = bridge.getProxyTelemetry();
      final deltaUp = (t.bytesUp - _lastSessionUp).clamp(0, 1 << 40);
      final deltaDown = (t.bytesDown - _lastSessionDown).clamp(0, 1 << 40);
      _lastSessionUp = t.bytesUp;
      _lastSessionDown = t.bytesDown;

      final cumUp = (_baseUpBytes + t.bytesUp).clamp(0, 1 << 60);
      final cumDown = (_baseDownBytes + t.bytesDown).clamp(0, 1 << 60);
      final cumDnsTotal = (_baseDnsTotal + t.dnsTotalQueries).clamp(0, 1 << 60);
      final cumDnsHits = (_baseDnsHits + t.dnsCacheHits).clamp(0, 1 << 60);

      final freshSessionEvents = _clearedRequestCutoffEventId > 0
          ? t.recentEvents
              .where((e) => e.eventId > _clearedRequestCutoffEventId)
              .toList(growable: false)
          : t.recentEvents;
      final mergedEvents = <KansoTimelineRow>[
        ...freshSessionEvents,
        ..._baseEvents,
      ];
      final reqLimit = (!kIsWeb && Platform.isIOS)
          ? 128
          : state.settings.maxHistoryEvents;
      final cappedEvents = (reqLimit > 0 && mergedEvents.length > reqLimit)
          ? mergedEvents.sublist(0, reqLimit)
          : mergedEvents;

      final dnsLimit = (!kIsWeb && Platform.isIOS) ? 128 : 1000;
      final mergedDns = <KansoDnsEvent>[
        ...t.recentDns,
        ..._baseDnsEvents,
      ];
      final cappedDns =
          mergedDns.length > dnsLimit ? mergedDns.sublist(0, dnsLimit) : mergedDns;

      final nowTick = DateTime.now();
      final curHour = nowTick.millisecondsSinceEpoch ~/ 3600000;
      if (deltaUp > 0 || deltaDown > 0) {
        final prevH = _sessionHourlyLive[curHour];
        _sessionHourlyLive[curHour] = KansoHourlyBucket(
          hourBucket: curHour,
          bytesUp: (prevH?.bytesUp ?? 0) + deltaUp,
          bytesDown: (prevH?.bytesDown ?? 0) + deltaDown,
          connCount: (prevH?.connCount ?? 0) +
              (t.activeConns > 0 ? 1 : 0),
          blockedCount: prevH?.blockedCount ?? 0,
        );
      }
      final mergedHourly = _mergeHourlyBuckets(
        _baseHourly,
        _sessionHourlyLive.values.toList(growable: false),
      );
      final todayStartHour =
          DateTime(nowTick.year, nowTick.month, nowTick.day)
                  .millisecondsSinceEpoch ~/
              3600000;
      final realTodayTotal = mergedHourly
          .where((h) => h.hourBucket >= todayStartHour)
          .fold<int>(0, (sum, h) => sum + h.bytesUp + h.bytesDown);

      // Real-time cumulative per-app / per-domain / per-node byte ledgers:
      // account every byte delta from BOTH active connections and newly closed
      // events every second with zero double-counting and zero ring-cap loss.
      var appMap = state.appTrafficTotals;
      var domainMap = state.domainTrafficTotals;
      var nodeMap = state.nodeTrafficTotals;
      var ledgerMutated = false;

      void addToLedger(
        String? proc,
        String domain,
        String outbound,
        String action,
        int dUp,
        int dDown,
        bool isNewConn,
      ) {
        if (dUp <= 0 && dDown <= 0 && !isNewConn) return;
        if (!ledgerMutated) {
          appMap = Map<String, KansoTrafficRow>.from(appMap);
          domainMap = Map<String, KansoTrafficRow>.from(domainMap);
          nodeMap = Map<String, KansoTrafficRow>.from(nodeMap);
          ledgerMutated = true;
        }
        final blockedDelta =
            (isNewConn && action.toUpperCase() == 'REJECT') ? 1 : 0;
        final connDelta = isNewConn ? 1 : 0;

        void bump(Map<String, KansoTrafficRow> target, String? rawKey) {
          final k = rawKey?.trim();
          if (k == null || k.isEmpty) return;
          final cur = target[k];
          if (cur == null) {
            target[k] = KansoTrafficRow(
              key: k,
              bytesUp: dUp,
              bytesDown: dDown,
              connCount: connDelta,
              blockedCount: blockedDelta,
            );
          } else {
            target[k] = KansoTrafficRow(
              key: k,
              bytesUp: cur.bytesUp + dUp,
              bytesDown: cur.bytesDown + dDown,
              connCount: cur.connCount + connDelta,
              blockedCount: cur.blockedCount + blockedDelta,
            );
          }
        }

        bump(appMap, proc);
        bump(domainMap, domain);
        bump(nodeMap, outbound);
      }

      for (final c in t.activeConnList) {
        final prev = _connAccounted[c.connId];
        final dUp = (c.bytesUp - (prev?.up ?? 0)).clamp(0, 1 << 40);
        final dDown = (c.bytesDown - (prev?.down ?? 0)).clamp(0, 1 << 40);
        addToLedger(
          c.processName,
          c.targetDisplay,
          c.outboundLabel,
          c.action,
          dUp,
          dDown,
          prev == null,
        );
        _connAccounted[c.connId] = (up: c.bytesUp, down: c.bytesDown);
      }

      var maxClosedId = _lastLedgerClosedEventId;
      for (final ev in t.recentEvents) {
        if (ev.eventId <= _lastLedgerClosedEventId) continue;
        if (ev.eventId > maxClosedId) maxClosedId = ev.eventId;
        final prev = _connAccounted.remove(ev.eventId);
        final dUp = (ev.bytesUp - (prev?.up ?? 0)).clamp(0, 1 << 40);
        final dDown = (ev.bytesDown - (prev?.down ?? 0)).clamp(0, 1 << 40);
        addToLedger(
          ev.processName,
          ev.targetDisplay,
          ev.outboundLabel,
          ev.action,
          dUp,
          dDown,
          prev == null,
        );
      }
      _lastLedgerClosedEventId = maxClosedId;
      if (_connAccounted.length > 2048) {
        final liveIds = t.activeConnList.map((c) => c.connId).toSet();
        _connAccounted.removeWhere((id, _) => !liveIds.contains(id));
      }

      if (deltaUp > 0 ||
          deltaDown > 0 ||
          t.recentEvents.length + _baseEvents.length !=
              state.timelineEvents.length) {
        _dirtyTelemetry = true;
      }

      const maxSamples = 60;
      final nextUp = <double>[...state.speedHistoryUp, deltaUp.toDouble()];
      final nextDown = <double>[...state.speedHistoryDown, deltaDown.toDouble()];
      final liveRss =
          KansoTelemetryService.currentAppRssBytes() ?? state.appRssBytes;
      final effectiveRules = t.ruleCount > 0 ? t.ruleCount : state.ruleCount;
      final effectiveWorkers =
          t.workerThreads > 0 ? t.workerThreads : state.kernelWorkers;
      // Honest Xo in-process runtime footprint from live kernel counters:
      // Rust/TLS static runtime (~2 MiB) + Tokio worker stacks/slabs +
      // compiled FST/AC/Trie rules + active connection buffers + Xray/DNS rings.
      final rawXoBytes = (2 * 1024 * 1024) +
          (effectiveWorkers * 512 * 1024) +
          (effectiveRules * 192) +
          (t.activeConns * 64 * 1024) +
          ((t.recentEvents.length + t.recentDns.length) * 512);
      final xoKernelBytes = liveRss != null && liveRss > 0
          ? rawXoBytes.clamp(0, liveRss)
          : rawXoBytes;
      state = state.copyWith(
        activeGen: t.compileGen > 0 ? t.compileGen : state.activeGen,
        ruleCount: effectiveRules,
        appRssBytes: liveRss,
        memBytes: xoKernelBytes,
        upBps: deltaUp,
        downBps: deltaDown,
        peakUpBps: deltaUp > state.peakUpBps ? deltaUp : state.peakUpBps,
        peakDownBps:
            deltaDown > state.peakDownBps ? deltaDown : state.peakDownBps,
        totalUpBytes: cumUp,
        totalDownBytes: cumDown,
        todayTotalBytes: realTodayTotal,
        activeConns: t.activeConns,
        activeConnList: t.activeConnList,
        timelineEvents: cappedEvents,
        dnsQueries: cappedDns,
        dnsTotalQueries: cumDnsTotal,
        dnsCacheHits: cumDnsHits,
        droppedEvents: t.droppedEvents,
        kernelWorkers: t.workerThreads,
        kernelMaxActiveConns: t.maxActiveConns,
        kernelRelayBufBytes: t.relayBufBytes,
        kernelDnsCacheCap: t.dnsCacheCap,
        kernelXrayRingCap: t.xrayRingCap,
        hourlyBuckets: mergedHourly,
        appTrafficTotals: appMap,
        domainTrafficTotals: domainMap,
        nodeTrafficTotals: nodeMap,
        speedHistoryUp: nextUp.length > maxSamples
            ? nextUp.sublist(nextUp.length - maxSamples)
            : nextUp,
        speedHistoryDown: nextDown.length > maxSamples
            ? nextDown.sublist(nextDown.length - maxSamples)
            : nextDown,
      );

      _tickSincePersist++;
      if (_dirtyTelemetry && _tickSincePersist >= 8) {
        _persist();
      }
    });
  }

  Future<void> selectActiveNode(KansoProxyNode node) async {
    final validRtt = !node.isError ? node.rttMs : null;
    state = state.copyWith(
      activeNodeName: node.displayName,
      activeNodeRttMs: validRtt,
      clearActiveNodeRtt: validRtt == null,
      clearBanner: true,
    );
    _persist();
    if (state.connectionState == KansoConnectionVisualState.connected) {
      await triggerHotReload();
    }
  }

  Future<String?> updateNodeJson(String oldHash, String editedNodeJson) async {
    final bridge = ref.read(kansoBridgeProvider);
    try {
      final updated = await bridge.validateNodeJson(editedNodeJson);
      final wasActive = state.nodes.any(
        (n) =>
            n.endpointHashHex == oldHash &&
            n.displayName == state.activeNodeName,
      );
      final nextNodes = state.nodes
          .map((n) => n.endpointHashHex == oldHash ? updated : n)
          .toList(growable: false);
      state = state.copyWith(
        nodes: nextNodes,
        activeNodeName:
            wasActive ? updated.displayName : state.activeNodeName,
        clearBanner: true,
      );
      _persist();
      if (wasActive &&
          state.connectionState == KansoConnectionVisualState.connected) {
        await triggerHotReload();
      }
      return null;
    } catch (e) {
      return e is StateError ? e.message : e.toString();
    }
  }

  void dismissBanner() {
    state = state.copyWith(clearBanner: true);
  }

  void setCaptureActive(bool active) {
    state = state.copyWith(captureActive: active);
  }

  void addOverrideRule(KansoOverrideLane lane, String ruleText) {
    final trimmed = ruleText.trim();
    if (trimmed.isEmpty) return;
    final item = KansoOverrideRuleItem(
      id: 'ov_${DateTime.now().microsecondsSinceEpoch}',
      lane: lane,
      ruleText: trimmed,
    );
    state = state.copyWith(
      overrideRules: <KansoOverrideRuleItem>[...state.overrideRules, item],
    );
    _persist();
    if (state.connectionState == KansoConnectionVisualState.connected) {
      unawaited(triggerHotReload());
    }
  }

  void moveOverrideRule(String id, KansoOverrideLane targetLane) {
    final next = state.overrideRules
        .map((r) => r.id == id ? r.copyWith(lane: targetLane) : r)
        .toList(growable: false);
    state = state.copyWith(overrideRules: next);
    _persist();
    if (state.connectionState == KansoConnectionVisualState.connected) {
      unawaited(triggerHotReload());
    }
  }

  void removeOverrideRule(String id) {
    state = state.copyWith(
      overrideRules:
          state.overrideRules.where((r) => r.id != id).toList(growable: false),
    );
    _persist();
    if (state.connectionState == KansoConnectionVisualState.connected) {
      unawaited(triggerHotReload());
    }
  }

  void setStatsFilter({KansoStatsWindow? window, KansoStatsDimension? dim}) {
    state = state.copyWith(
      statsWindow: window ?? state.statsWindow,
      statsDimension: dim ?? state.statsDimension,
    );
  }

  void updateSettings(KansoSettingsState Function(KansoSettingsState) mutate) {
    final next = mutate(state.settings);
    KansoHaptics.enabled = next.hapticsEnabled;
    state = state.copyWith(settings: next);
    _persist();
  }

  Future<({
    String? error,
    int nodeCount,
    int groupCount,
    String format,
    List<String> warnings,
  })> importSubscriptionText(String raw) async {
    final trimmed = raw.trim();
    if (trimmed.isEmpty) {
      return (
        error: '请输入订阅链接、YAML 或节点 URI 内容',
        nodeCount: 0,
        groupCount: 0,
        format: '',
        warnings: const <String>[],
      );
    }

    String payload = trimmed;
    final singleLine = !trimmed.contains('\n') && !trimmed.contains('\r');
    final lower = trimmed.toLowerCase();
    if (singleLine &&
        (lower.startsWith('http://') || lower.startsWith('https://'))) {
      final activeProxyPort =
          state.connectionState == KansoConnectionVisualState.connected &&
                  state.runMode != KansoRunMode.direct
              ? state.settings.localMixedPort
              : null;
      final fetched = await _fetchSubscriptionUrl(
        trimmed,
        proxyPort: activeProxyPort,
      );
      if (fetched.error != null) {
        state = state.copyWith(lastBannerMessage: fetched.error);
        return (
          error: fetched.error,
          nodeCount: 0,
          groupCount: 0,
          format: 'url',
          warnings: const <String>[],
        );
      }
      payload = fetched.body!;
    }

    try {
      final bridge = ref.read(kansoBridgeProvider);
      final res = await bridge.importSubscriptionText(payload);
      if (res.nodes.isEmpty) {
        final detail = res.warnings.isNotEmpty
            ? res.warnings.first
            : '请检查内容是否为有效的 Clash/Mihomo YAML、Base64 订阅或节点 URI';
        final msg = '未解析出任何可用节点：$detail';
        state = state.copyWith(
          lastImportWarnings: res.warnings,
          lastBannerMessage: msg,
        );
        return (
          error: msg,
          nodeCount: 0,
          groupCount: res.groups.length,
          format: res.detectedFormat,
          warnings: res.warnings,
        );
      }
      state = state.copyWith(
        nodes: res.nodes,
        groups: res.groups,
        activeNodeName: res.nodes.first.displayName,
        lastImportWarnings: res.warnings,
        clearBanner: true,
      );
      _persist();
      return (
        error: null,
        nodeCount: res.nodes.length,
        groupCount: res.groups.length,
        format: res.detectedFormat,
        warnings: res.warnings,
      );
    } catch (e) {
      final msg = e is StateError ? e.message : e.toString();
      state = state.copyWith(lastBannerMessage: msg);
      return (
        error: msg,
        nodeCount: 0,
        groupCount: 0,
        format: '',
        warnings: const <String>[],
      );
    }
  }

  static bool _isLoopbackHost(String host) {
    final h = host.toLowerCase();
    return h == 'localhost' || h == '127.0.0.1' || h == '::1';
  }

  static Future<({String? body, String? error})> _fetchSubscriptionUrl(
    String rawUrl, {
    int? proxyPort,
  }) async {
    if (kIsWeb) {
      return (body: null, error: '当前环境不支持直接拉取订阅链接');
    }
    final initialUri = Uri.tryParse(rawUrl);
    if (initialUri == null || !initialUri.hasAuthority) {
      return (body: null, error: '订阅链接格式无效');
    }
    final initialScheme = initialUri.scheme.toLowerCase();
    if (initialScheme == 'http' && !_isLoopbackHost(initialUri.host)) {
      return (
        body: null,
        error: '出于安全防护，已拒绝明文 HTTP 订阅链接（防止 Token 泄露或中间人篡改），请改用 HTTPS 链接',
      );
    }
    if (initialScheme != 'https' && initialScheme != 'http') {
      return (body: null, error: '仅支持 HTTPS 订阅链接');
    }
    const maxBytes = 16 * 1024 * 1024;
    const timeout = Duration(seconds: 15);
    HttpClient? client;
    try {
      client = HttpClient()..connectionTimeout = timeout;
      if (proxyPort != null && proxyPort > 0) {
        // Route subscription fetches through the active local proxy to avoid
        // leaking the user's real local IP and subscription token on ISP links.
        client.findProxy = (_) => 'PROXY 127.0.0.1:$proxyPort';
      }
      var current = initialUri;
      HttpClientResponse? res;
      for (var hop = 0; hop <= 5; hop++) {
        final req = await client.getUrl(current).timeout(timeout);
        req.followRedirects = false;
        req.headers.set(
          HttpHeaders.userAgentHeader,
          'clash.meta/1.19 Kanso/0.1',
        );
        req.headers.set(HttpHeaders.acceptHeader, '*/*');
        final candidate = await req.close().timeout(timeout);
        if (candidate.isRedirect ||
            candidate.statusCode == 301 ||
            candidate.statusCode == 302 ||
            candidate.statusCode == 303 ||
            candidate.statusCode == 307 ||
            candidate.statusCode == 308) {
          final loc = candidate.headers.value(HttpHeaders.locationHeader);
          await candidate.drain<void>();
          if (loc == null || loc.isEmpty) {
            return (body: null, error: '订阅链接重定向缺少目标地址');
          }
          final next = current.resolve(loc);
          if (next.scheme.toLowerCase() != 'https' &&
              !_isLoopbackHost(next.host)) {
            return (
              body: null,
              error: '已阻止订阅链接降级重定向至明文 HTTP：${next.host}',
            );
          }
          current = next;
          continue;
        }
        res = candidate;
        break;
      }
      if (res == null) {
        return (body: null, error: '订阅链接重定向次数过多');
      }
      if (res.statusCode < 200 || res.statusCode >= 300) {
        return (body: null, error: '订阅链接下载失败（HTTP ${res.statusCode}）');
      }
      final chunks = <int>[];
      await for (final part in res.timeout(timeout)) {
        chunks.addAll(part);
        if (chunks.length > maxBytes) {
          return (body: null, error: '订阅内容超过 16 MB 安全上限');
        }
      }
      if (chunks.isEmpty) {
        return (body: null, error: '订阅链接返回了空内容');
      }
      final text = utf8.decode(chunks, allowMalformed: true).trim();
      return (body: text, error: null);
    } on TimeoutException {
      return (body: null, error: '订阅链接下载超时（15s）');
    } on SocketException {
      return (body: null, error: '无法连接订阅服务器，请检查网络或链接');
    } on HandshakeException {
      return (body: null, error: '订阅服务器 TLS 握手失败');
    } catch (e) {
      return (body: null, error: '订阅链接下载失败：$e');
    } finally {
      client?.close(force: true);
    }
  }

  Future<String?> runSimulation({
    required String runtimeBinPath,
    required String host,
    String? dstIp,
    required int dstPort,
    required String network,
    required String platform,
    String? processName,
    required List<String> overlayRules,
  }) async {
    try {
      final bridge = ref.read(kansoBridgeProvider);
      final sim = await bridge.simulateRule(
        runtimeBinPath: runtimeBinPath,
        host: host,
        dstIp: dstIp,
        dstPort: dstPort,
        network: network,
        platform: platform,
        processName: processName,
        overlayRules: overlayRules,
      );
      state = state.copyWith(lastSimResult: sim, clearBanner: true);
      return null;
    } catch (e) {
      return e.toString();
    }
  }

  void toggleIpMask() {
    state = state.copyWith(ipMasked: !state.ipMasked);
  }

  Future<void> refreshIpInfo({
    int? proxyPortOverride,
    bool allowDirectFallback = false,
  }) async {
    if (state.ipRefreshing && proxyPortOverride == null) return;
    state = state.copyWith(ipRefreshing: true);
    final proxyActive =
        state.connectionState == KansoConnectionVisualState.connected ||
            state.connectionState == KansoConnectionVisualState.connecting;
    final effectivePort = proxyPortOverride ??
        (proxyActive ? state.settings.localMixedPort : null);
    final requireProxy = proxyActive &&
        !allowDirectFallback &&
        state.runMode != KansoRunMode.direct;
    final snap = await KansoIpService.fetch(
      proxyPort: (effectivePort != null && effectivePort > 0)
          ? effectivePort
          : null,
      requireProxy: requireProxy,
    );
    state = state.copyWith(ipInfo: snap, ipRefreshing: false);
  }

  void refreshMemory() {
    final rss = KansoTelemetryService.currentAppRssBytes();
    if (rss != null) {
      state = state.copyWith(appRssBytes: rss);
    }
  }

  Future<void> _refreshIpThenServices({int? proxyPortOverride}) async {
    await refreshIpInfo(proxyPortOverride: proxyPortOverride);
    await probeServices(proxyPortOverride: proxyPortOverride);
  }

  Future<void> probeServices({int? proxyPortOverride}) async {
    final effectivePort = proxyPortOverride ??
        (state.connectionState == KansoConnectionVisualState.connected
            ? state.settings.localMixedPort
            : null);
    final viaProxy = effectivePort != null &&
        effectivePort > 0 &&
        state.runMode != KansoRunMode.direct;
    // In Global mode, ALWAYS probe overseas targets through the proxy — never
    // fall back to direct domestic probes based on a stale pre-connect China IP.
    final useDomestic = !viaProxy ||
        (state.runMode != KansoRunMode.global &&
            KansoTelemetryService.isChinaIp(state.ipInfo));
    final targets = useDomestic
        ? KansoTelemetryService.domesticTargets
        : KansoTelemetryService.defaultTargets;
    state = state.copyWith(
      serviceProbes: targets
          .map((t) => t.copyWith(checking: true, failed: false))
          .toList(growable: false),
    );
    final results = await Future.wait(
      targets.map(
        (t) => KansoTelemetryService.probe(
          t,
          proxyPort: useDomestic ? null : effectivePort,
        ),
      ),
    );
    state = state.copyWith(serviceProbes: results);
  }

  /// Select a member outbound for a named strategy group. If the selected
  /// member matches an imported proxy node and the group is primary (`PROXY` or
  /// the first group), also switches the active outbound node seamlessly.
  Future<void> selectGroupMember(String groupName, String memberName) async {
    final nextGroups = state.groups.map((g) {
      if (g.name != groupName) return g;
      return g.copyWith(selectedMember: memberName);
    }).toList(growable: false);
    state = state.copyWith(groups: nextGroups);
    _persist();

    final isPrimary = groupName.toUpperCase() == 'PROXY' ||
        (nextGroups.isNotEmpty && nextGroups.first.name == groupName);
    if (isPrimary) {
      if (memberName == 'DIRECT') {
        await setRunMode(KansoRunMode.direct);
        return;
      }
      for (final n in state.nodes) {
        if (n.displayName == memberName) {
          await selectActiveNode(n);
          break;
        }
      }
    }
  }

  /// Add a custom strategy group (e.g. `select`, `url-test`, `fallback`, `load-balance`).
  void addStrategyGroup({
    required String name,
    required String kind,
    bool failClosed = false,
  }) {
    final trimmed = name.trim();
    if (trimmed.isEmpty) return;
    if (state.groups.any((g) => g.name.toLowerCase() == trimmed.toLowerCase())) {
      return;
    }
    final defaultMember = state.activeNodeName ??
        (state.nodes.isNotEmpty ? state.nodes.first.displayName : 'DIRECT');
    final next = <KansoProxyGroup>[
      ...state.groups,
      KansoProxyGroup(
        name: trimmed,
        kind: kind,
        memberCount: state.nodes.length + 2,
        failClosed: failClosed,
        selectedMember: defaultMember,
      ),
    ];
    state = state.copyWith(groups: next);
    _persist();
  }

  /// Remove a strategy group by name.
  void removeStrategyGroup(String name) {
    final next = state.groups
        .where((g) => g.name != name)
        .toList(growable: false);
    state = state.copyWith(groups: next);
    _persist();
  }

  /// Automatically pick the lowest-RTT healthy node for a strategy group.
  Future<KansoProxyNode?> autoSelectFastestInGroup(String groupName) async {
    final healthy = state.nodes
        .where((n) => !n.isError && n.rttMs != null)
        .toList(growable: false)
      ..sort((a, b) => a.rttMs!.compareTo(b.rttMs!));
    if (healthy.isEmpty) return null;
    final best = healthy.first;
    await selectGroupMember(groupName, best.displayName);
    return best;
  }

  Future<String?> toggleSystemProxy(bool enabled) async {
    final bridge = ref.read(kansoBridgeProvider);
    if (!kIsWeb && Platform.isWindows && bridge.isReady) {
      try {
        await bridge.applySystemProxy(
          enable: enabled,
          server: '127.0.0.1:${state.settings.localMixedPort}',
        );
      } catch (e) {
        return e is StateError ? e.message : e.toString();
      }
    }
    state = state.copyWith(systemProxyEnabled: enabled);
    return null;
  }

  void toggleLanProxy(bool enabled) {
    state = state.copyWith(
      settings: state.settings.copyWith(allowLan: enabled),
    );
    _persist();
  }

  Future<String?> toggleTunMode(bool enabled) async {
    final isTestEnv = !kIsWeb && Platform.environment.containsKey('FLUTTER_TEST');
    if (kIsWeb || !Platform.isWindows || isTestEnv) {
      state = state.copyWith(
        tunActive: enabled,
        settings: state.settings.copyWith(useTunMode: enabled),
      );
      _persist();
      return null;
    }

    if (!enabled) {
      final sharedDir = await _resolveWindowsSharedDir();
      await KansoWindowsTunManager.stopHelperTun(sharedDir: sharedDir);
      state = state.copyWith(
        tunActive: false,
        settings: state.settings.copyWith(useTunMode: false),
      );
      _persist();
      return null;
    }

    // Enabling Windows TUN requires Administrator privileges for Wintun + routes.
    final admin = await KansoWindowsTunManager.isRunningAsAdmin();
    state = state.copyWith(isAdmin: admin);
    if (!admin) {
      // Persist intent, stop current proxy cleanly to free port 7890, then
      // trigger Windows UAC elevation & auto-restart with `--enable-tun`.
      state = state.copyWith(
        settings: state.settings.copyWith(useTunMode: true),
      );
      _persist();
      final wasConnected =
          state.connectionState == KansoConnectionVisualState.connected;
      if (wasConnected) {
        await stopProxyAndRestore();
      }
      final launched = await KansoWindowsTunManager.relaunchElevatedForTun();
      if (launched) {
        // Elevated Kanso is booting with `--enable-tun`; exit non-admin process.
        exit(0);
      }
      state = state.copyWith(
        tunActive: false,
        settings: state.settings.copyWith(useTunMode: false),
      );
      _persist();
      return '已取消管理员授权，虚拟网卡未开启';
    }

    // Already running as Administrator: ensure active node is connected so
    // `xo-active-node.json` is written, then launch Wintun via `xo-helper.exe`.
    final node = activeNode;
    if (node == null || node.nodeJson.isEmpty) {
      state = state.copyWith(
        tunActive: false,
        settings: state.settings.copyWith(useTunMode: false),
      );
      _persist();
      return '请先在「节点」页面选择或导入可用节点，再开启虚拟网卡';
    }

    if (state.connectionState != KansoConnectionVisualState.connected) {
      await toggleConnection();
      if (state.connectionState != KansoConnectionVisualState.connected) {
        state = state.copyWith(
          tunActive: false,
          settings: state.settings.copyWith(useTunMode: false),
        );
        _persist();
        return state.lastBannerMessage ?? '代理核心启动失败，无法开启虚拟网卡';
      }
    }

    final sanitizedJson = node.sanitizedNodeJson(
      enforceTlsCertVerify: state.settings.enforceTlsCertVerify,
    );
    await _syncActiveNodeToSharedDir(sanitizedJson);
    final sharedDir = await _resolveWindowsSharedDir();
    if (sharedDir == null) {
      return '无法定位共享交换目录，虚拟网卡启动失败';
    }

    final res = await KansoWindowsTunManager.startHelperTun(
      sharedDir: sharedDir,
      mode: _modeWire(state.runMode),
    );
    if (!res.ok) {
      state = state.copyWith(
        tunActive: false,
        settings: state.settings.copyWith(useTunMode: false),
      );
      _persist();
      return res.error ?? '虚拟网卡启动失败';
    }

    state = state.copyWith(
      tunActive: true,
      settings: state.settings.copyWith(useTunMode: true),
      clearBanner: true,
    );
    _persist();
    return null;
  }

  void pushRateSample(int upBps, int downBps) {
    const maxSamples = 60;
    final nextUp = <double>[...state.speedHistoryUp, upBps.toDouble()];
    final nextDown = <double>[...state.speedHistoryDown, downBps.toDouble()];
    state = state.copyWith(
      upBps: upBps,
      downBps: downBps,
      peakUpBps: upBps > state.peakUpBps ? upBps : state.peakUpBps,
      peakDownBps: downBps > state.peakDownBps ? downBps : state.peakDownBps,
      speedHistoryUp: nextUp.length > maxSamples
          ? nextUp.sublist(nextUp.length - maxSamples)
          : nextUp,
      speedHistoryDown: nextDown.length > maxSamples
          ? nextDown.sublist(nextDown.length - maxSamples)
          : nextDown,
    );
  }

  void addImportedNodeLocal(KansoProxyNode node) {
    state = state.copyWith(
      nodes: <KansoProxyNode>[...state.nodes, node],
      activeNodeName: state.activeNodeName ?? node.displayName,
    );
    _persist();
  }

  Future<KansoNodeProbeResult> probeNode(
    KansoProxyNode node, {
    bool measureSpeed = false,
  }) async {
    if (node.nodeJson.isEmpty) {
      const fail = KansoNodeProbeResult(
        ok: false,
        error: '当前节点缺少完整配置数据，请重新导入',
      );
      _applyNodeProbe(node.endpointHashHex, fail);
      return fail;
    }

    final hash = node.endpointHashHex;
    state = state.copyWith(
      testingNodeHashes: <String>{...state.testingNodeHashes, hash},
    );
    try {
      final bridge = ref.read(kansoBridgeProvider);
      final res = await bridge.probeNode(
        nodeJson: node.sanitizedNodeJson(
          enforceTlsCertVerify: state.settings.enforceTlsCertVerify,
        ),
        measureSpeed: measureSpeed,
        timeoutMs: measureSpeed ? 18000 : 10000,
      );
      _applyNodeProbe(hash, res);
      return res;
    } catch (e) {
      final fail = KansoNodeProbeResult(
        ok: false,
        error: e is StateError ? e.message : e.toString(),
      );
      _applyNodeProbe(hash, fail);
      return fail;
    } finally {
      final nextSet = Set<String>.from(state.testingNodeHashes)..remove(hash);
      state = state.copyWith(testingNodeHashes: nextSet);
    }
  }

  void _applyNodeProbe(String hash, KansoNodeProbeResult res) {
    final activeName = state.activeNodeName;
    int? activeRtt = state.activeNodeRttMs;
    final nextNodes = state.nodes.map((n) {
      if (n.endpointHashHex != hash) return n;
      final updated = n.copyWithProbe(res);
      if (updated.displayName == activeName && res.ok) {
        activeRtt = res.rttMs;
      }
      return updated;
    }).toList(growable: false);
    state = state.copyWith(
      nodes: nextNodes,
      activeNodeRttMs: activeRtt,
    );
    _persist();
  }

  Future<void> probeAllNodes({
    bool measureSpeed = false,
    int concurrency = 4,
  }) async {
    final snapshot = List<KansoProxyNode>.from(state.nodes);
    if (snapshot.isEmpty) return;
    final workerCount = measureSpeed ? 1 : concurrency.clamp(1, 6);
    var nextIdx = 0;
    Future<void> runWorker() async {
      while (true) {
        final idx = nextIdx++;
        if (idx >= snapshot.length) return;
        await probeNode(snapshot[idx], measureSpeed: measureSpeed);
      }
    }

    await Future.wait(
      List<Future<void>>.generate(
        workerCount < snapshot.length ? workerCount : snapshot.length,
        (_) => runWorker(),
      ),
    );
  }
}

final kansoAppProvider =
    NotifierProvider<KansoAppNotifier, KansoAppState>(KansoAppNotifier.new);
