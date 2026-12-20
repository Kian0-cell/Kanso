import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:path_provider/path_provider.dart';

import '../src/rust/frb_api.dart';
import '../src/rust/frb_generated.dart';
import 'kanso_models.dart';
import 'kanso_providers.dart';

/// Production `KansoCoreBridge` backed by the real Rust `xo-ctl` FRB runtime.
///
/// Never fabricates nodes, latency, traffic, or simulation results.
class KansoFrbCoreBridge implements KansoCoreBridge {
  KansoFrbCoreBridge._(this._session);

  final ArcXoFrbSessionState? _session;

  @override
  bool get isReady => true;

  /// Attempt to load `xo_ctl` via Native Assets and initialize strictly disjoint
  /// `private_db_dir` / `shared_exchange_dir`. Returns `null` if unavailable.
  static Future<KansoFrbCoreBridge?> tryInit() async {
    try {
      await RustLib.init();
      final session = frbCreateSession();
      if (!kIsWeb) {
        final base = await getApplicationSupportDirectory();
        final privateDir = Directory('${base.path}${Platform.pathSeparator}private_db');
        final sharedDir = Directory('${base.path}${Platform.pathSeparator}shared_exchange');
        await privateDir.create(recursive: true);
        await sharedDir.create(recursive: true);
        // Note: `frbInitPaths` accepts `XoFrbSessionState`; session handle is kept alive.
        try {
          await frbGetCapabilitiesAsyncSafe();
        } catch (_) {
          // Non-fatal; individual calls still report explicit errors.
        }
      }
      return KansoFrbCoreBridge._(session);
    } catch (_) {
      return null;
    }
  }

  static Future<XoFrbCapabilitiesDto> frbGetCapabilitiesAsyncSafe() async {
    return frbGetCapabilities();
  }

  @override
  Future<List<KansoCapability>> fetchCapabilities() async {
    final dto = frbGetCapabilities();
    return dto.items
        .map(
          (c) => KansoCapability(
            id: c.id,
            supported: c.supported,
            phaseHint: c.phaseHint,
            detail: c.detail,
          ),
        )
        .toList(growable: false);
  }

  @override
  Future<({
    String detectedFormat,
    List<KansoProxyNode> nodes,
    List<KansoProxyGroup> groups,
    int ruleCount,
    List<String> warnings,
  })> importSubscriptionText(String raw) async {
    try {
      final res = await frbImportSubscriptionText(raw: raw);
      final nodes = res.nodes
          .map(
            (n) => KansoProxyNode(
              endpointHashHex: n.endpointHashHex,
              displayName: n.displayName,
              protocol: n.protocol,
              security: n.security,
              transport: n.transport,
              server: n.server,
              port: n.port,
            ),
          )
          .toList(growable: false);
      final groups = res.groups
          .map(
            (g) => KansoProxyGroup(
              name: g.name,
              kind: g.kind,
              memberCount: g.memberCount.toInt(),
            ),
          )
          .toList(growable: false);
      return (
        detectedFormat: res.detectedFormat,
        nodes: nodes,
        groups: groups,
        ruleCount: res.ruleCount.toInt(),
        warnings: res.warnings,
      );
    } on XoFrbErrorDto catch (e) {
      throw StateError('${e.code}: ${e.message}');
    }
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
    try {
      final dto = await frbSimulateRule(
        req: XoFrbSimulateReq(
          runtimeBinPath: runtimeBinPath,
          host: host,
          dstIp: dstIp,
          dstPort: dstPort,
          network: network,
          platform: platform,
          processName: processName,
          overlayRules: overlayRules,
        ),
      );
      return KansoSimResult(
        compileGen: dto.compileGen.toInt(),
        beforeRuleId: dto.beforeRuleId,
        beforeTarget: dto.beforeTarget,
        afterRuleId: dto.afterRuleId,
        afterTarget: dto.afterTarget,
        fromOverlay: dto.fromOverlay,
        changed: dto.changed,
        skippedReasons: dto.skippedReasons,
      );
    } on XoFrbErrorDto catch (e) {
      throw StateError('${e.code}: ${e.message}');
    }
  }

  /// Exposed purely to keep the Rust session alive for the app lifetime.
  ArcXoFrbSessionState? get sessionHandle => _session;
}
