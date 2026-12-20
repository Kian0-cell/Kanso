import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../design/kanso_design.dart';
import 'kanso_ip_info.dart';
import 'kanso_models.dart';
import 'kanso_service_probe.dart';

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

class KansoAppNotifier extends Notifier<KansoAppState> {
  @override
  KansoAppState build() => const KansoAppState();

  void completeOnboarding() {
    state = state.copyWith(onboardingCompleted: true);
  }

  void setRunMode(KansoRunMode mode) {
    state = state.copyWith(runMode: mode);
  }

  void setRulePreset(KansoRulePreset preset) {
    state = state.copyWith(rulePreset: preset);
  }

  void toggleConnection() {
    if (state.nodes.isEmpty &&
        state.connectionState == KansoConnectionVisualState.disconnected) {
      state = state.copyWith(
        connectionState: KansoConnectionVisualState.error,
        lastBannerMessage: '尚未导入任何可用节点。请前往「节点」或「扩展」导入配置后重试。',
      );
      return;
    }
    final next = state.connectionState == KansoConnectionVisualState.connected
        ? KansoConnectionVisualState.disconnected
        : KansoConnectionVisualState.connected;
    state = state.copyWith(
      connectionState: next,
      connectedSince:
          next == KansoConnectionVisualState.connected ? DateTime.now() : null,
      clearConnectedSince: next != KansoConnectionVisualState.connected,
      clearBanner: true,
    );
  }

  void dismissBanner() {
    state = state.copyWith(clearBanner: true);
  }

  void setCaptureActive(bool active) {
    state = state.copyWith(captureActive: active);
  }

  void selectGroupMember(String groupName, String member) {
    final updated = state.groups
        .map(
          (g) => g.name == groupName
              ? KansoProxyGroup(
                  name: g.name,
                  kind: g.kind,
                  memberCount: g.memberCount,
                  failClosed: g.failClosed,
                  selectedMember: member,
                )
              : g,
        )
        .toList(growable: false);
    state = state.copyWith(groups: updated);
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
  }

  void moveOverrideRule(String id, KansoOverrideLane targetLane) {
    final next = state.overrideRules
        .map((r) => r.id == id ? r.copyWith(lane: targetLane) : r)
        .toList(growable: false);
    state = state.copyWith(overrideRules: next);
  }

  void removeOverrideRule(String id) {
    state = state.copyWith(
      overrideRules:
          state.overrideRules.where((r) => r.id != id).toList(growable: false),
    );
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
      final fetched = await _fetchSubscriptionUrl(trimmed);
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

  static Future<({String? body, String? error})> _fetchSubscriptionUrl(
    String rawUrl,
  ) async {
    if (kIsWeb) {
      return (body: null, error: '当前环境不支持直接拉取订阅链接');
    }
    final uri = Uri.tryParse(rawUrl);
    if (uri == null || !uri.hasAuthority) {
      return (body: null, error: '订阅链接格式无效');
    }
    const maxBytes = 16 * 1024 * 1024;
    const timeout = Duration(seconds: 15);
    HttpClient? client;
    try {
      client = HttpClient()..connectionTimeout = timeout;
      final req = await client.getUrl(uri).timeout(timeout);
      req.followRedirects = true;
      req.maxRedirects = 5;
      req.headers.set(
        HttpHeaders.userAgentHeader,
        'clash.meta/1.19 Kanso/0.1',
      );
      req.headers.set(HttpHeaders.acceptHeader, '*/*');
      final res = await req.close().timeout(timeout);
      if (res.statusCode < 200 || res.statusCode >= 300) {
        return (body: null, error: '订阅链接下载失败（HTTP ${res.statusCode}）');
      }
      final chunks = <int>[];
      await for (final part in res.timeout(timeout)) {
        chunks.addAll(part);
        if (chunks.length > maxBytes) {
          return (body: null, error: '订阅内容超过 16 MiB 安全上限');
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

  Future<void> refreshIpInfo() async {
    if (state.ipRefreshing) return;
    state = state.copyWith(ipRefreshing: true);
    final snap = await KansoIpService.fetch();
    state = state.copyWith(ipInfo: snap, ipRefreshing: false);
  }

  void refreshMemory() {
    final rss = KansoTelemetryService.currentAppRssBytes();
    if (rss != null) {
      state = state.copyWith(appRssBytes: rss);
    }
  }

  Future<void> probeServices() async {
    final targets = KansoTelemetryService.defaultTargets;
    state = state.copyWith(
      serviceProbes: targets
          .map((t) => t.copyWith(checking: true, failed: false))
          .toList(growable: false),
    );
    final results = await Future.wait(
      targets.map(KansoTelemetryService.probe),
    );
    state = state.copyWith(serviceProbes: results);
  }

  void toggleSystemProxy(bool enabled) {
    state = state.copyWith(systemProxyEnabled: enabled);
  }

  void toggleLanProxy(bool enabled) {
    state = state.copyWith(
      settings: state.settings.copyWith(allowLan: enabled),
    );
  }

  void toggleTunMode(bool enabled) {
    state = state.copyWith(
      settings: state.settings.copyWith(useTunMode: enabled),
    );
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
  }
}

final kansoAppProvider =
    NotifierProvider<KansoAppNotifier, KansoAppState>(KansoAppNotifier.new);
