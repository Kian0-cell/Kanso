import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../design/kanso_design.dart';
import 'kanso_ip_info.dart';
import 'kanso_models.dart';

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
    state = state.copyWith(connectionState: next, clearBanner: true);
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

  Future<String?> importSubscriptionText(String raw) async {
    try {
      final bridge = ref.read(kansoBridgeProvider);
      final res = await bridge.importSubscriptionText(raw);
      state = state.copyWith(
        nodes: res.nodes,
        groups: res.groups,
        activeNodeName: res.nodes.isEmpty ? null : res.nodes.first.displayName,
        lastImportWarnings: res.warnings,
        clearBanner: true,
      );
      return null;
    } catch (e) {
      final msg = e is StateError ? e.message : e.toString();
      state = state.copyWith(lastBannerMessage: msg);
      return msg;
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

  void pushRateSample(int upBps, int downBps) {
    const maxSamples = 60;
    final nextUp = <double>[...state.speedHistoryUp, upBps.toDouble()];
    final nextDown = <double>[...state.speedHistoryDown, downBps.toDouble()];
    state = state.copyWith(
      upBps: upBps,
      downBps: downBps,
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
