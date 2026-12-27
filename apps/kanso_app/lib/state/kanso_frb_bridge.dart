import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:path_provider/path_provider.dart';

import '../design/kanso_design.dart';
import '../src/rust/frb_api.dart';
import '../src/rust/frb_generated.dart';
import 'kanso_models.dart';
import 'kanso_providers.dart';

/// Production `KansoCoreBridge` backed by the real Rust `xo-ctl` FRB runtime,
/// including embedded `XoEngine` live proxy startup, telemetry, node validation,
/// and Windows `HKCU` system proxy management.
class KansoFrbCoreBridge implements KansoCoreBridge {
  KansoFrbCoreBridge._(this._session, this._backupDir);

  final ArcXoFrbSessionState? _session;
  final String? _backupDir;

  @override
  bool get isReady => true;

  /// Attempt to load `xo_ctl` via Native Assets and prepare disjoint storage dirs.
  static Future<KansoFrbCoreBridge?> tryInit() async {
    try {
      await RustLib.init();
      final session = frbCreateSession();
      String? backupDir;
      if (!kIsWeb) {
        final base = await getApplicationSupportDirectory();
        final privateDir = Directory(
          '${base.path}${Platform.pathSeparator}private_db',
        );
        final sharedDir = Directory(
          '${base.path}${Platform.pathSeparator}shared_exchange',
        );
        await privateDir.create(recursive: true);
        await sharedDir.create(recursive: true);
        backupDir = privateDir.path;
      }
      return KansoFrbCoreBridge._(session, backupDir);
    } catch (_) {
      return null;
    }
  }

  static KansoProxyNode _mapNode(XoFrbProxyNodeDto n) => KansoProxyNode(
        endpointHashHex: n.endpointHashHex,
        displayName: n.displayName,
        protocol: n.protocol,
        encryption: n.encryption,
        flow: n.flow,
        sni: n.sni,
        security: n.security,
        transport: n.transport,
        server: n.server,
        port: n.port,
        nodeJson: n.nodeJson,
      );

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
      return (
        detectedFormat: res.detectedFormat,
        nodes: res.nodes.map(_mapNode).toList(growable: false),
        groups: res.groups
            .map(
              (g) => KansoProxyGroup(
                name: g.name,
                kind: g.kind,
                memberCount: g.memberCount.toInt(),
              ),
            )
            .toList(growable: false),
        ruleCount: res.ruleCount.toInt(),
        warnings: res.warnings,
      );
    } on XoFrbErrorDto catch (e) {
      throw StateError('${e.code}: ${e.message}');
    }
  }

  @override
  Future<KansoProxyNode> validateNodeJson(String nodeJson) async {
    try {
      final dto = await frbValidateNodeJson(nodeJson: nodeJson);
      return _mapNode(dto);
    } on XoFrbErrorDto catch (e) {
      throw StateError('${e.code}: ${e.message}');
    }
  }

  @override
  Future<KansoNodeProbeResult> probeNode({
    required String nodeJson,
    required bool measureSpeed,
    int timeoutMs = 10000,
  }) async {
    final res = await frbProbeNode(
      nodeJson: nodeJson,
      measureSpeed: measureSpeed,
      timeoutMs: BigInt.from(timeoutMs),
    );
    return KansoNodeProbeResult(
      ok: res.ok,
      rttMs: res.rttMs?.toInt(),
      handshakeMs: res.handshakeMs?.toInt(),
      httpStatus: res.httpStatus,
      downBps: res.downBps?.toInt(),
      speedBytes: res.speedBytes.toInt(),
      error: res.error,
      speedError: res.speedError,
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
    try {
      final res = await frbStartProxyEx(
        nodeJson: nodeJson,
        runMode: runMode,
        rulePreset: rulePreset,
        overrideRules: overrideRules,
        httpPort: httpPort,
        socksPort: socksPort,
        allowLan: allowLan,
      );
      return (
        httpPort: res.httpPort,
        socksPort: res.socksPort,
        compileGen: res.compileGen.toInt(),
        ruleCount: res.ruleCount.toInt(),
        nodeName: res.nodeName,
        protocol: res.protocol,
        encryption: res.encryption,
        security: res.security,
        transport: res.transport,
        warnings: res.warnings,
      );
    } on XoFrbErrorDto catch (e) {
      throw StateError('${e.code}: ${e.message}');
    }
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
    try {
      final res = await frbReloadProxy(
        nodeJson: nodeJson,
        runMode: runMode,
        rulePreset: rulePreset,
        overrideRules: overrideRules,
      );
      return (
        compileGen: res.compileGen.toInt(),
        ruleCount: res.ruleCount.toInt(),
        nodeName: res.nodeName,
        warnings: res.warnings,
      );
    } on XoFrbErrorDto catch (e) {
      throw StateError('${e.code}: ${e.message}');
    }
  }

  @override
  Future<void> stopProxy() => frbStopProxy();

  @override
  KansoLiveTelemetrySnapshot getProxyTelemetry() {
    final t = frbGetProxyTelemetry();
    final nowMs = DateTime.now().millisecondsSinceEpoch;
    return KansoLiveTelemetrySnapshot(
      running: t.running,
      httpPort: t.httpPort,
      socksPort: t.socksPort,
      activeNodeName: t.activeNodeName,
      compileGen: t.compileGen.toInt(),
      ruleCount: t.ruleCount.toInt(),
      bytesUp: t.bytesUp.toInt(),
      bytesDown: t.bytesDown.toInt(),
      totalConns: t.totalConns.toInt(),
      activeConns: t.activeConns.toInt(),
      dnsTotalQueries: t.dnsTotalQueries.toInt(),
      dnsCacheHits: t.dnsCacheHits.toInt(),
      droppedEvents: t.droppedEvents.toInt(),
      workerThreads: t.workerThreads,
      maxActiveConns: t.maxActiveConns,
      relayBufBytes: t.relayBufBytes,
      dnsCacheCap: t.dnsCacheCap,
      xrayRingCap: t.xrayRingCap,
      activeConnList: t.activeConnList
          .map(
            (c) {
              final rawProto = c.inboundProto;
              final sep = rawProto.indexOf('|');
              final proto = sep > 0 ? rawProto.substring(0, sep) : rawProto;
              final procName = sep > 0 && sep + 1 < rawProto.length
                  ? rawProto.substring(sep + 1)
                  : null;
              return KansoActiveConn(
                connId: c.connId.toInt(),
                compileGen: c.compileGen.toInt(),
                ruleId: c.ruleId,
                inboundProto: proto,
                targetDisplay: c.targetDisplay,
                processName: procName,
                outboundLabel: c.outboundLabel,
                action: c.action,
                bytesUp: c.bytesUp.toInt(),
                bytesDown: c.bytesDown.toInt(),
                handshakeUs: c.tHandshakeUs.toInt(),
                startedUnixMs: c.startedUnixMs.toInt(),
              );
            },
          )
          .toList(growable: false),
      recentEvents: t.recentEvents
          .map(
            (ev) {
              final rawProto = ev.inboundProto;
              final sep = rawProto.indexOf('|');
              final proto = sep > 0 ? rawProto.substring(0, sep) : rawProto;
              final procName =
                  sep > 0 && sep + 1 < rawProto.length
                      ? rawProto.substring(sep + 1)
                      : null;
              return KansoTimelineRow(
                eventId: ev.eventId.toInt(),
                compileGen: ev.compileGen.toInt(),
                ruleId: ev.ruleId,
                tsUnixMs: nowMs,
                inboundProto: proto,
                targetDisplay: ev.targetDisplay,
                processName: procName,
                outboundLabel: ev.outboundLabel,
                action: ev.action,
                bytesUp: ev.bytesUp.toInt(),
                bytesDown: ev.bytesDown.toInt(),
                endReason: ev.endReason,
                stages: <KansoWaterfallStage>[
                  if (ev.tRouteUs.toInt() > 0)
                    KansoWaterfallStage(
                      label: '规则匹配',
                      durationMicros: ev.tRouteUs.toInt(),
                    ),
                  if (ev.tDnsUs.toInt() > 0)
                    KansoWaterfallStage(
                      label: 'DNS 解析',
                      durationMicros: ev.tDnsUs.toInt(),
                    ),
                  if (ev.tHandshakeUs.toInt() > 0)
                    KansoWaterfallStage(
                      label: '连接握手',
                      durationMicros: ev.tHandshakeUs.toInt(),
                    ),
                  if (ev.tTtfbUs.toInt() > 0)
                    KansoWaterfallStage(
                      label: '首字节',
                      durationMicros: ev.tTtfbUs.toInt(),
                    ),
                  if (ev.tEndUs.toInt() > 0)
                    KansoWaterfallStage(
                      label: '总耗时',
                      durationMicros: ev.tEndUs.toInt(),
                    ),
                ],
              );
            },
          )
          .toList(growable: false),
      recentDns: t.recentDns
          .map(
            (d) => KansoDnsEvent(
              eventId: d.eventId.toInt(),
              tsUnixMs: d.tsUnixMs.toInt(),
              domain: d.domain,
              qtype: d.qtype,
              cacheHit: d.cacheHit,
              latencyUs: d.latencyUs.toInt(),
              resultSummary: d.resultSummary,
              failed: d.failed,
            ),
          )
          .toList(growable: false),
      hourlyBuckets: t.hourlyBuckets
          .map(
            (h) => KansoHourlyBucket(
              hourBucket: h.hourBucket.toInt(),
              bytesUp: h.bytesUp.toInt(),
              bytesDown: h.bytesDown.toInt(),
              connCount: h.connCount.toInt(),
              blockedCount: h.blockedCount.toInt(),
            ),
          )
          .toList(growable: false),
    );
  }

  @override
  Future<void> applySystemProxy({
    required bool enable,
    required String server,
    String bypassList =
        '<local>;localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*',
  }) async {
    final dir = _backupDir;
    if (dir == null || kIsWeb) return;
    try {
      await frbApplySystemProxy(
        privateBackupDir: dir,
        enable: enable,
        server: server,
        bypassList: bypassList,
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

  ArcXoFrbSessionState? get sessionHandle => _session;
}
