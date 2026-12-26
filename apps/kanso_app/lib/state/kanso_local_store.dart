import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:material_ui/material_ui.dart' show ThemeMode;
import 'package:path_provider/path_provider.dart';

import '../design/kanso_design.dart';
import '../src/rust/frb_api.dart';
import 'kanso_models.dart';

/// Snapshot of user-owned data persisted across app restarts.
///
/// Schema v2 additionally persists cumulative traffic counters, peak rates,
/// recent X-Ray connection events, DNS query logs, hourly buckets, and per-node
/// probe history / sparklines strictly inside the app's private directory.
class KansoPersistedSnapshot {
  const KansoPersistedSnapshot({
    this.onboardingCompleted,
    this.runMode,
    this.rulePreset,
    this.activeNodeName,
    this.nodes = const <KansoProxyNode>[],
    this.groups = const <KansoProxyGroup>[],
    this.overrideRules = const <KansoOverrideRuleItem>[],
    this.settings,
    this.totalUpBytes = 0,
    this.totalDownBytes = 0,
    this.peakUpBps = 0,
    this.peakDownBps = 0,
    this.dnsTotalQueries = 0,
    this.dnsCacheHits = 0,
    this.timelineEvents = const <KansoTimelineRow>[],
    this.dnsQueries = const <KansoDnsEvent>[],
    this.hourlyBuckets = const <KansoHourlyBucket>[],
    this.appTrafficTotals = const <String, KansoTrafficRow>{},
    this.domainTrafficTotals = const <String, KansoTrafficRow>{},
    this.nodeTrafficTotals = const <String, KansoTrafficRow>{},
  });

  final bool? onboardingCompleted;
  final KansoRunMode? runMode;
  final KansoRulePreset? rulePreset;
  final String? activeNodeName;
  final List<KansoProxyNode> nodes;
  final List<KansoProxyGroup> groups;
  final List<KansoOverrideRuleItem> overrideRules;
  final KansoSettingsState? settings;
  final int totalUpBytes;
  final int totalDownBytes;
  final int peakUpBps;
  final int peakDownBps;
  final int dnsTotalQueries;
  final int dnsCacheHits;
  final List<KansoTimelineRow> timelineEvents;
  final List<KansoDnsEvent> dnsQueries;
  final List<KansoHourlyBucket> hourlyBuckets;
  final Map<String, KansoTrafficRow> appTrafficTotals;
  final Map<String, KansoTrafficRow> domainTrafficTotals;
  final Map<String, KansoTrafficRow> nodeTrafficTotals;

  Map<String, Object?> toJson() => <String, Object?>{
        'schemaVersion': 2,
        'onboardingCompleted': onboardingCompleted,
        'runMode': runMode?.name,
        'rulePreset': rulePreset?.name,
        'activeNodeName': activeNodeName,
        'nodes': nodes
            .map(
              (n) => <String, Object?>{
                'endpointHashHex': n.endpointHashHex,
                'displayName': n.displayName,
                'protocol': n.protocol,
                'encryption': n.encryption,
                'flow': n.flow,
                'sni': n.sni,
                'security': n.security,
                'transport': n.transport,
                'server': n.server,
                'port': n.port,
                'nodeJson': n.nodeJson,
                if (n.rttMs != null) 'rttMs': n.rttMs,
                if (n.handshakeMs != null) 'handshakeMs': n.handshakeMs,
                if (n.httpStatus != null) 'httpStatus': n.httpStatus,
                if (n.downBps != null) 'downBps': n.downBps,
                if (n.speedBytes > 0) 'speedBytes': n.speedBytes,
                if (n.isError) 'isError': n.isError,
                if (n.lastTestedAt != null)
                  'lastTestedAtMs': n.lastTestedAt!.millisecondsSinceEpoch,
                if (n.sparkline.isNotEmpty) 'sparkline': n.sparkline,
              },
            )
            .toList(growable: false),
        'groups': groups
            .map(
              (g) => <String, Object?>{
                'name': g.name,
                'kind': g.kind,
                'memberCount': g.memberCount,
                'failClosed': g.failClosed,
                'selectedMember': g.selectedMember,
              },
            )
            .toList(growable: false),
        'overrideRules': overrideRules
            .map(
              (r) => <String, Object?>{
                'id': r.id,
                'lane': r.lane.id,
                'ruleText': r.ruleText,
                'status': r.status,
                'note': r.note,
              },
            )
            .toList(growable: false),
        if (settings != null) 'settings': _settingsToJson(settings!),
        'telemetry': <String, Object?>{
          'totalUpBytes': totalUpBytes,
          'totalDownBytes': totalDownBytes,
          'peakUpBps': peakUpBps,
          'peakDownBps': peakDownBps,
          'dnsTotalQueries': dnsTotalQueries,
          'dnsCacheHits': dnsCacheHits,
          'timelineEvents': (() {
            final limit = (!kIsWeb && Platform.isIOS)
                ? 128
                : (settings?.maxHistoryEvents ?? 1000);
            final src = limit > 0
                ? timelineEvents.take(limit)
                : timelineEvents;
            return src.map(
                (e) => <String, Object?>{
                  'eventId': e.eventId,
                  'compileGen': e.compileGen,
                  if (e.ruleId != null) 'ruleId': e.ruleId,
                  'tsUnixMs': e.tsUnixMs,
                  'inboundProto': e.inboundProto,
                  'targetDisplay': e.targetDisplay,
                  if (e.processName != null) 'processName': e.processName,
                  'outboundLabel': e.outboundLabel,
                  'action': e.action,
                  'bytesUp': e.bytesUp,
                  'bytesDown': e.bytesDown,
                  'endReason': e.endReason,
                  if (e.ruleRawText != null) 'ruleRawText': e.ruleRawText,
                  if (e.ruleLane != null) 'ruleLane': e.ruleLane,
                  if (e.archivedGen) 'archivedGen': e.archivedGen,
                  if (e.stages.isNotEmpty)
                    'stages': e.stages
                        .map(
                          (s) => <String, Object?>{
                            'label': s.label,
                            'durationMicros': s.durationMicros,
                            if (s.isMitm) 'isMitm': s.isMitm,
                          },
                        )
                        .toList(growable: false),
                },
              )
              .toList(growable: false);
          })(),
          'dnsQueries': dnsQueries
              .take((!kIsWeb && Platform.isIOS) ? 128 : 1000)
              .map(
                (d) => <String, Object?>{
                  'eventId': d.eventId,
                  'tsUnixMs': d.tsUnixMs,
                  'domain': d.domain,
                  'qtype': d.qtype,
                  'cacheHit': d.cacheHit,
                  'latencyUs': d.latencyUs,
                  'resultSummary': d.resultSummary,
                  'failed': d.failed,
                },
              )
              .toList(growable: false),
          'hourlyBuckets': hourlyBuckets
              .take(720)
              .map(
                (h) => <String, Object?>{
                  'hourBucket': h.hourBucket,
                  'bytesUp': h.bytesUp,
                  'bytesDown': h.bytesDown,
                  'connCount': h.connCount,
                  'blockedCount': h.blockedCount,
                },
              )
              .toList(growable: false),
          'appTrafficTotals': _trafficMapToJson(appTrafficTotals, maxEntries: 256),
          'domainTrafficTotals':
              _trafficMapToJson(domainTrafficTotals, maxEntries: 512),
          'nodeTrafficTotals':
              _trafficMapToJson(nodeTrafficTotals, maxEntries: 128),
        },
      };

  static List<Map<String, Object?>> _trafficMapToJson(
    Map<String, KansoTrafficRow> map, {
    required int maxEntries,
  }) {
    final sorted = map.values.toList(growable: false)
      ..sort(
        (a, b) => (b.bytesUp + b.bytesDown).compareTo(a.bytesUp + a.bytesDown),
      );
    return sorted
        .take(maxEntries)
        .map(
          (r) => <String, Object?>{
            'key': r.key,
            'bytesUp': r.bytesUp,
            'bytesDown': r.bytesDown,
            'connCount': r.connCount,
            'blockedCount': r.blockedCount,
          },
        )
        .toList(growable: false);
  }

  static Map<String, KansoTrafficRow> _trafficMapFromJson(Object? raw) {
    final out = <String, KansoTrafficRow>{};
    if (raw is! List) return out;
    for (final item in raw) {
      if (item is! Map) continue;
      final key = (item['key'] as String? ?? '').trim();
      if (key.isEmpty) continue;
      out[key] = KansoTrafficRow(
        key: key,
        bytesUp: item['bytesUp'] is int ? item['bytesUp'] as int : 0,
        bytesDown: item['bytesDown'] is int ? item['bytesDown'] as int : 0,
        connCount: item['connCount'] is int ? item['connCount'] as int : 0,
        blockedCount:
            item['blockedCount'] is int ? item['blockedCount'] as int : 0,
      );
    }
    return out;
  }

  static KansoPersistedSnapshot? fromJson(Map<String, Object?> map) {
    final version = map['schemaVersion'];
    if (version != 1 && version != 2) return null;

    final rawNodes = map['nodes'];
    final nodes = <KansoProxyNode>[];
    if (rawNodes is List) {
      for (final item in rawNodes) {
        if (item is! Map) continue;
        final name = item['displayName'];
        final server = item['server'];
        final port = item['port'];
        final hash = item['endpointHashHex'];
        if (name is! String || server is! String || port is! int) continue;
        final rawSpark = item['sparkline'];
        final spark = rawSpark is List
            ? rawSpark
                .whereType<num>()
                .map((v) => v.toDouble())
                .toList(growable: false)
            : const <double>[];
        final testedMs = item['lastTestedAtMs'];
        nodes.add(
          KansoProxyNode(
            endpointHashHex: hash is String ? hash : '',
            displayName: name,
            protocol: item['protocol'] is String ? item['protocol'] as String : '',
            encryption:
                item['encryption'] is String ? item['encryption'] as String : '',
            flow: item['flow'] is String ? item['flow'] as String : null,
            sni: item['sni'] is String ? item['sni'] as String : null,
            security: item['security'] is String ? item['security'] as String : '',
            transport:
                item['transport'] is String ? item['transport'] as String : '',
            server: server,
            port: port,
            nodeJson: item['nodeJson'] is String ? item['nodeJson'] as String : '',
            rttMs: item['rttMs'] is int ? item['rttMs'] as int : null,
            handshakeMs:
                item['handshakeMs'] is int ? item['handshakeMs'] as int : null,
            httpStatus:
                item['httpStatus'] is int ? item['httpStatus'] as int : null,
            downBps: item['downBps'] is int ? item['downBps'] as int : null,
            speedBytes:
                item['speedBytes'] is int ? item['speedBytes'] as int : 0,
            isError: item['isError'] == true,
            lastTestedAt: testedMs is int
                ? DateTime.fromMillisecondsSinceEpoch(testedMs)
                : null,
            sparkline: spark,
          ),
        );
      }
    }

    final rawGroups = map['groups'];
    final groups = <KansoProxyGroup>[];
    if (rawGroups is List) {
      for (final item in rawGroups) {
        if (item is! Map) continue;
        final name = item['name'];
        final kind = item['kind'];
        final count = item['memberCount'];
        if (name is! String || kind is! String || count is! int) continue;
        groups.add(
          KansoProxyGroup(
            name: name,
            kind: kind,
            memberCount: count,
            failClosed: item['failClosed'] == true,
            selectedMember: item['selectedMember'] is String
                ? item['selectedMember'] as String
                : null,
          ),
        );
      }
    }

    final rawRules = map['overrideRules'];
    final rules = <KansoOverrideRuleItem>[];
    if (rawRules is List) {
      for (final item in rawRules) {
        if (item is! Map) continue;
        final id = item['id'];
        final laneId = item['lane'];
        final text = item['ruleText'];
        if (id is! String || laneId is! String || text is! String) continue;
        final lane = KansoOverrideLane.values.firstWhere(
          (l) => l.id == laneId,
          orElse: () => KansoOverrideLane.profilePrepend,
        );
        rules.add(
          KansoOverrideRuleItem(
            id: id,
            lane: lane,
            ruleText: text,
            status: item['status'] is String ? item['status'] as String : 'Applied',
            note: item['note'] is String ? item['note'] as String : null,
          ),
        );
      }
    }

    final rawSettings = map['settings'];
    final settings = rawSettings is Map
        ? _settingsFromJson(rawSettings.cast<String, Object?>())
        : null;

    var totalUp = 0;
    var totalDown = 0;
    var peakUp = 0;
    var peakDown = 0;
    var dnsTotal = 0;
    var dnsHits = 0;
    final timeline = <KansoTimelineRow>[];
    final dns = <KansoDnsEvent>[];
    final hourly = <KansoHourlyBucket>[];

    final rawTel = map['telemetry'];
    if (rawTel is Map) {
      final tm = rawTel.cast<String, Object?>();
      totalUp = tm['totalUpBytes'] is int ? tm['totalUpBytes'] as int : 0;
      totalDown = tm['totalDownBytes'] is int ? tm['totalDownBytes'] as int : 0;
      peakUp = tm['peakUpBps'] is int ? tm['peakUpBps'] as int : 0;
      peakDown = tm['peakDownBps'] is int ? tm['peakDownBps'] as int : 0;
      dnsTotal = tm['dnsTotalQueries'] is int ? tm['dnsTotalQueries'] as int : 0;
      dnsHits = tm['dnsCacheHits'] is int ? tm['dnsCacheHits'] as int : 0;

      final rawEvs = tm['timelineEvents'];
      if (rawEvs is List) {
        for (final item in rawEvs) {
          if (item is! Map) continue;
          final target = item['targetDisplay'];
          final outbound = item['outboundLabel'];
          final action = item['action'];
          if (target is! String || outbound is! String || action is! String) {
            continue;
          }
          final rawStages = item['stages'];
          final stages = <KansoWaterfallStage>[];
          if (rawStages is List) {
            for (final s in rawStages) {
              if (s is! Map) continue;
              final lbl = s['label'];
              final dur = s['durationMicros'];
              if (lbl is String && dur is int) {
                stages.add(
                  KansoWaterfallStage(
                    label: lbl,
                    durationMicros: dur,
                    isMitm: s['isMitm'] == true,
                  ),
                );
              }
            }
          }
          timeline.add(
            KansoTimelineRow(
              eventId: item['eventId'] is int ? item['eventId'] as int : 0,
              compileGen:
                  item['compileGen'] is int ? item['compileGen'] as int : 1,
              ruleId: item['ruleId'] is int ? item['ruleId'] as int : null,
              tsUnixMs: item['tsUnixMs'] is int ? item['tsUnixMs'] as int : 0,
              inboundProto: item['inboundProto'] is String
                  ? item['inboundProto'] as String
                  : 'http',
              targetDisplay: target,
              processName: item['processName'] is String
                  ? item['processName'] as String
                  : null,
              outboundLabel: outbound,
              action: action,
              bytesUp: item['bytesUp'] is int ? item['bytesUp'] as int : 0,
              bytesDown: item['bytesDown'] is int ? item['bytesDown'] as int : 0,
              endReason: item['endReason'] is String
                  ? item['endReason'] as String
                  : 'normal',
              ruleRawText: item['ruleRawText'] is String
                  ? item['ruleRawText'] as String
                  : null,
              ruleLane:
                  item['ruleLane'] is String ? item['ruleLane'] as String : null,
              archivedGen: item['archivedGen'] == true,
              stages: stages,
            ),
          );
        }
      }

      final rawDns = tm['dnsQueries'];
      if (rawDns is List) {
        for (final item in rawDns) {
          if (item is! Map) continue;
          final domain = item['domain'];
          if (domain is! String) continue;
          dns.add(
            KansoDnsEvent(
              eventId: item['eventId'] is int ? item['eventId'] as int : 0,
              tsUnixMs: item['tsUnixMs'] is int ? item['tsUnixMs'] as int : 0,
              domain: domain,
              qtype: item['qtype'] is String ? item['qtype'] as String : 'A/AAAA',
              cacheHit: item['cacheHit'] == true,
              latencyUs: item['latencyUs'] is int ? item['latencyUs'] as int : 0,
              resultSummary: item['resultSummary'] is String
                  ? item['resultSummary'] as String
                  : '',
              failed: item['failed'] == true,
            ),
          );
        }
      }

      final rawHourly = tm['hourlyBuckets'];
      if (rawHourly is List) {
        for (final item in rawHourly) {
          if (item is! Map) continue;
          final hb = item['hourBucket'];
          if (hb is! int) continue;
          hourly.add(
            KansoHourlyBucket(
              hourBucket: hb,
              bytesUp: item['bytesUp'] is int ? item['bytesUp'] as int : 0,
              bytesDown: item['bytesDown'] is int ? item['bytesDown'] as int : 0,
              connCount: item['connCount'] is int ? item['connCount'] as int : 0,
              blockedCount:
                  item['blockedCount'] is int ? item['blockedCount'] as int : 0,
            ),
          );
        }
      }
    }

    return KansoPersistedSnapshot(
      onboardingCompleted: map['onboardingCompleted'] is bool
          ? map['onboardingCompleted'] as bool
          : null,
      runMode: _enumByName(KansoRunMode.values, map['runMode']),
      rulePreset: _enumByName(KansoRulePreset.values, map['rulePreset']),
      activeNodeName: map['activeNodeName'] is String
          ? map['activeNodeName'] as String
          : null,
      nodes: nodes,
      groups: groups,
      overrideRules: rules,
      settings: settings,
      totalUpBytes: totalUp,
      totalDownBytes: totalDown,
      peakUpBps: peakUp,
      peakDownBps: peakDown,
      dnsTotalQueries: dnsTotal,
      dnsCacheHits: dnsHits,
      timelineEvents: timeline,
      dnsQueries: dns,
      hourlyBuckets: hourly,
      appTrafficTotals: map['telemetry'] is Map
          ? _trafficMapFromJson(
              (map['telemetry'] as Map)['appTrafficTotals'],
            )
          : const <String, KansoTrafficRow>{},
      domainTrafficTotals: map['telemetry'] is Map
          ? _trafficMapFromJson(
              (map['telemetry'] as Map)['domainTrafficTotals'],
            )
          : const <String, KansoTrafficRow>{},
      nodeTrafficTotals: map['telemetry'] is Map
          ? _trafficMapFromJson(
              (map['telemetry'] as Map)['nodeTrafficTotals'],
            )
          : const <String, KansoTrafficRow>{},
    );
  }

  static Map<String, Object?> _settingsToJson(KansoSettingsState s) =>
      <String, Object?>{
        'transportPreset': s.transportPreset.name,
        'defaultRunMode': s.defaultRunMode.name,
        'loopbackExempt': s.loopbackExempt,
        'useTunMode': s.useTunMode,
        'dnsMode': s.dnsMode.name,
        'serveStale': s.serveStale,
        'ipv6Policy': s.ipv6Policy.name,
        'cleanupOnExit': s.cleanupOnExit,
        'disableSmhnr': s.disableSmhnr,
        'wfpKillSwitch': s.wfpKillSwitch,
        'launchMinimized': s.launchMinimized,
        'gameBypassList': s.gameBypassList,
        'themeMode': s.themeMode.name,
        'accentPreset': s.accentPreset.name,
        'glassMode': s.glassMode.name,
        'motionTier': s.motionTier.name,
        'hapticsEnabled': s.hapticsEnabled,
        'localeCode': s.localeCode,
        'captureAutoOffMinutes': s.captureAutoOffMinutes,
        'pinningBypassEnabled': s.pinningBypassEnabled,
        'ruleSourceMirror': s.ruleSourceMirror,
        'localMixedPort': s.localMixedPort,
        'allowLan': s.allowLan,
        'globalHotkey': s.globalHotkey,
        'minimizeToTrayOnClose': s.minimizeToTrayOnClose,
        'sidebarCollapsed': s.sidebarCollapsed,
        'maxHistoryEvents': s.maxHistoryEvents,
        'trafficChartMode': s.trafficChartMode.name,
        'enforceTlsCertVerify': s.enforceTlsCertVerify,
        'iosStrictAllNetworks': s.iosStrictAllNetworks,
      };

  static KansoSettingsState _settingsFromJson(Map<String, Object?> m) {
    final defaults = const KansoSettingsState();
    final bypassRaw = m['gameBypassList'];
    final bypassList = bypassRaw is List
        ? bypassRaw.whereType<String>().toList(growable: false)
        : defaults.gameBypassList;
    return KansoSettingsState(
      transportPreset:
          _enumByName(KansoTransportPreset.values, m['transportPreset']) ??
              defaults.transportPreset,
      defaultRunMode:
          _enumByName(KansoRunMode.values, m['defaultRunMode']) ??
              defaults.defaultRunMode,
      loopbackExempt: m['loopbackExempt'] is bool
          ? m['loopbackExempt'] as bool
          : defaults.loopbackExempt,
      useTunMode: m['useTunMode'] is bool
          ? m['useTunMode'] as bool
          : defaults.useTunMode,
      dnsMode: _enumByName(KansoDnsMode.values, m['dnsMode']) ??
          defaults.dnsMode,
      serveStale: m['serveStale'] is bool
          ? m['serveStale'] as bool
          : defaults.serveStale,
      ipv6Policy: _enumByName(KansoIpv6Policy.values, m['ipv6Policy']) ??
          defaults.ipv6Policy,
      cleanupOnExit: m['cleanupOnExit'] is bool
          ? m['cleanupOnExit'] as bool
          : defaults.cleanupOnExit,
      disableSmhnr: m['disableSmhnr'] is bool
          ? m['disableSmhnr'] as bool
          : defaults.disableSmhnr,
      wfpKillSwitch: m['wfpKillSwitch'] is bool
          ? m['wfpKillSwitch'] as bool
          : defaults.wfpKillSwitch,
      launchMinimized: m['launchMinimized'] is bool
          ? m['launchMinimized'] as bool
          : defaults.launchMinimized,
      gameBypassList: bypassList,
      themeMode: _enumByName(ThemeMode.values, m['themeMode']) ??
          defaults.themeMode,
      accentPreset:
          _enumByName(KansoAccentPreset.values, m['accentPreset']) ??
              defaults.accentPreset,
      glassMode:
          _enumByName(KansoGlassMaterialMode.values, m['glassMode']) ??
              defaults.glassMode,
      motionTier: _enumByName(KansoMotionTier.values, m['motionTier']) ??
          defaults.motionTier,
      hapticsEnabled: m['hapticsEnabled'] is bool
          ? m['hapticsEnabled'] as bool
          : defaults.hapticsEnabled,
      localeCode: m['localeCode'] is String
          ? m['localeCode'] as String
          : defaults.localeCode,
      captureAutoOffMinutes: m['captureAutoOffMinutes'] is int
          ? m['captureAutoOffMinutes'] as int
          : defaults.captureAutoOffMinutes,
      pinningBypassEnabled: m['pinningBypassEnabled'] is bool
          ? m['pinningBypassEnabled'] as bool
          : defaults.pinningBypassEnabled,
      ruleSourceMirror: m['ruleSourceMirror'] is String
          ? m['ruleSourceMirror'] as String
          : defaults.ruleSourceMirror,
      localMixedPort: m['localMixedPort'] is int
          ? (m['localMixedPort'] as int).clamp(1, 65534)
          : defaults.localMixedPort,
      allowLan:
          m['allowLan'] is bool ? m['allowLan'] as bool : defaults.allowLan,
      globalHotkey: m['globalHotkey'] is String
          ? m['globalHotkey'] as String
          : defaults.globalHotkey,
      minimizeToTrayOnClose: m['minimizeToTrayOnClose'] is bool
          ? m['minimizeToTrayOnClose'] as bool
          : defaults.minimizeToTrayOnClose,
      sidebarCollapsed: m['sidebarCollapsed'] is bool
          ? m['sidebarCollapsed'] as bool
          : defaults.sidebarCollapsed,
      maxHistoryEvents: m['maxHistoryEvents'] is int &&
              (m['maxHistoryEvents'] == 0 ||
                  m['maxHistoryEvents'] == 1000 ||
                  m['maxHistoryEvents'] == 5000)
          ? m['maxHistoryEvents'] as int
          : defaults.maxHistoryEvents,
      trafficChartMode: KansoTrafficChartMode.values.firstWhere(
        (v) => v.name == m['trafficChartMode'],
        orElse: () => defaults.trafficChartMode,
      ),
      enforceTlsCertVerify: m['enforceTlsCertVerify'] is bool
          ? m['enforceTlsCertVerify'] as bool
          : defaults.enforceTlsCertVerify,
      iosStrictAllNetworks: m['iosStrictAllNetworks'] is bool
          ? m['iosStrictAllNetworks'] as bool
          : defaults.iosStrictAllNetworks,
    );
  }

  static T? _enumByName<T extends Enum>(List<T> values, Object? raw) {
    if (raw is! String) return null;
    for (final v in values) {
      if (v.name == raw) return v;
    }
    return null;
  }
}

/// Abstract local storage interface (injectable for hermetic tests).
abstract class KansoLocalStore {
  KansoPersistedSnapshot? get initialSnapshot;
  int? get storedBytes;
  Future<void> save(KansoPersistedSnapshot snapshot);
}

/// No-op store used by default in widget tests and web targets.
class KansoNoopLocalStore implements KansoLocalStore {
  const KansoNoopLocalStore();

  @override
  KansoPersistedSnapshot? get initialSnapshot => null;

  @override
  int? get storedBytes => null;

  @override
  Future<void> save(KansoPersistedSnapshot snapshot) async {}
}

/// Atomic file-backed store living strictly inside the app's private directory
/// (`<appSupportDir>/private_db/kanso_state.json`), never in shared App Group.
class KansoFileLocalStore implements KansoLocalStore {
  KansoFileLocalStore._(this._file, this.initialSnapshot, this._lastBytes);

  final File _file;
  @override
  final KansoPersistedSnapshot? initialSnapshot;
  int? _lastBytes;

  @override
  int? get storedBytes => _lastBytes;

  Future<void> _writeChain = Future<void>.value();

  static Future<KansoLocalStore> open() async {
    if (kIsWeb) return const KansoNoopLocalStore();
    try {
      final base = await getApplicationSupportDirectory();
      final dir = Directory('${base.path}${Platform.pathSeparator}private_db');
      await dir.create(recursive: true);
      final file = File('${dir.path}${Platform.pathSeparator}kanso_state.json');
      return await openAtFile(file);
    } catch (_) {
      return const KansoNoopLocalStore();
    }
  }

  /// Open directly at a given [file] (used by unit tests and desktop host).
  static Future<KansoFileLocalStore> openAtFile(File file) async {
    KansoPersistedSnapshot? loaded;
    int? size;
    try {
      if (await file.exists()) {
        size = await file.length();
        final raw = await file.readAsString();
        String jsonText = raw;
        if (raw.startsWith('XODPAPI1:') || raw.startsWith('XODPAPI2:')) {
          jsonText = frbUnprotectLocalJson(stored: raw);
        }
        final decoded = jsonDecode(jsonText);
        if (decoded is Map) {
          loaded = KansoPersistedSnapshot.fromJson(
            decoded.cast<String, Object?>(),
          );
        }
      }
    } catch (_) {
      loaded = null;
    }
    return KansoFileLocalStore._(file, loaded, size);
  }

  @override
  Future<void> save(KansoPersistedSnapshot snapshot) {
    final encoded = jsonEncode(snapshot.toJson());
    String payload = encoded;
    if (!kIsWeb && Platform.isWindows) {
      try {
        payload = frbProtectLocalJson(plaintext: encoded);
      } catch (_) {
        // Fallback when RustLib is not initialized (e.g. pure Dart unit tests).
        payload = encoded;
      }
    }
    _lastBytes = utf8.encode(payload).length;
    _writeChain = _writeChain.then((_) async {
      try {
        await _file.parent.create(recursive: true);
        final tmp = File('${_file.path}.tmp');
        await tmp.writeAsString(payload, flush: true);
        if (await _file.exists()) {
          // On Windows rename cannot overwrite an existing file atomically in
          // all versions; replace safely via delete+rename fallback.
          try {
            await tmp.rename(_file.path);
          } on FileSystemException {
            await _file.delete();
            await tmp.rename(_file.path);
          }
        } else {
          await tmp.rename(_file.path);
        }
      } catch (_) {
        // Keep UI responsive if disk write fails transiently.
      }
    });
    return _writeChain;
  }
}
