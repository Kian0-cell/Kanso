import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:material_ui/material_ui.dart' show ThemeMode;
import 'package:path_provider/path_provider.dart';

import '../design/kanso_design.dart';
import 'kanso_models.dart';

/// Snapshot of user-owned data persisted across app restarts.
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
  });

  final bool? onboardingCompleted;
  final KansoRunMode? runMode;
  final KansoRulePreset? rulePreset;
  final String? activeNodeName;
  final List<KansoProxyNode> nodes;
  final List<KansoProxyGroup> groups;
  final List<KansoOverrideRuleItem> overrideRules;
  final KansoSettingsState? settings;

  Map<String, Object?> toJson() => <String, Object?>{
        'schemaVersion': 1,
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
      };

  static KansoPersistedSnapshot? fromJson(Map<String, Object?> map) {
    final version = map['schemaVersion'];
    if (version != 1) return null;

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
  Future<void> save(KansoPersistedSnapshot snapshot);
}

/// No-op store used by default in widget tests and web targets.
class KansoNoopLocalStore implements KansoLocalStore {
  const KansoNoopLocalStore();

  @override
  KansoPersistedSnapshot? get initialSnapshot => null;

  @override
  Future<void> save(KansoPersistedSnapshot snapshot) async {}
}

/// Atomic file-backed store living strictly inside the app's private directory
/// (`<appSupportDir>/private_db/kanso_state.json`), never in shared App Group.
class KansoFileLocalStore implements KansoLocalStore {
  KansoFileLocalStore._(this._file, this.initialSnapshot);

  final File _file;
  @override
  final KansoPersistedSnapshot? initialSnapshot;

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
    try {
      if (await file.exists()) {
        final raw = await file.readAsString();
        final decoded = jsonDecode(raw);
        if (decoded is Map) {
          loaded = KansoPersistedSnapshot.fromJson(
            decoded.cast<String, Object?>(),
          );
        }
      }
    } catch (_) {
      loaded = null;
    }
    return KansoFileLocalStore._(file, loaded);
  }

  @override
  Future<void> save(KansoPersistedSnapshot snapshot) {
    final encoded = jsonEncode(snapshot.toJson());
    _writeChain = _writeChain.then((_) async {
      try {
        await _file.parent.create(recursive: true);
        final tmp = File('${_file.path}.tmp');
        await tmp.writeAsString(encoded, flush: true);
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
