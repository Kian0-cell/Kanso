import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:kanso_app/design/kanso_design.dart';
import 'package:kanso_app/state/kanso_local_store.dart';
import 'package:kanso_app/state/kanso_models.dart';

void main() {
  test('KansoFileLocalStore persists and restores nodes, selection, and settings', () async {
    final tmpDir = await Directory.systemTemp.createTemp('kanso_store_test_');
    addTearDown(() async {
      if (await tmpDir.exists()) {
        await tmpDir.delete(recursive: true);
      }
    });
    final file = File('${tmpDir.path}${Platform.pathSeparator}kanso_state.json');
    final store = await KansoFileLocalStore.openAtFile(file);
    expect(store.initialSnapshot, isNull);

    final testedAt = DateTime.fromMillisecondsSinceEpoch(1700000000123);
    final node = KansoProxyNode(
      endpointHashHex: 'deadbeef',
      displayName: 'YunYoo-DE-Xo',
      protocol: 'vless',
      encryption: 'mlkem768x25519plus.xorpub.0rtt.TESTKEY',
      flow: null,
      sni: 'de.example.com',
      security: 'tls',
      transport: 'xhttp',
      server: 'de.example.com',
      port: 443,
      nodeJson: '{"name":"YunYoo-DE-Xo"}',
      rttMs: 142,
      handshakeMs: 95,
      httpStatus: 204,
      downBps: 18 * 1024 * 1024,
      speedBytes: 12 * 1024 * 1024,
      lastTestedAt: testedAt,
      sparkline: const <double>[180, 162, 142],
    );
    await store.save(
      KansoPersistedSnapshot(
        onboardingCompleted: true,
        runMode: KansoRunMode.global,
        rulePreset: KansoRulePreset.bypassCn,
        activeNodeName: 'YunYoo-DE-Xo',
        nodes: <KansoProxyNode>[node],
        groups: const <KansoProxyGroup>[
          KansoProxyGroup(
            name: 'PROXY',
            kind: 'select',
            memberCount: 1,
            selectedMember: 'YunYoo-DE-Xo',
          ),
        ],
        overrideRules: const <KansoOverrideRuleItem>[
          KansoOverrideRuleItem(
            id: 'ov_1',
            lane: KansoOverrideLane.globalPrepend,
            ruleText: 'DOMAIN-SUFFIX,example.com,DIRECT',
          ),
        ],
        settings: const KansoSettingsState(localMixedPort: 8890, allowLan: true),
        totalUpBytes: 102400,
        totalDownBytes: 2048000,
        peakUpBps: 51200,
        peakDownBps: 1024000,
        dnsTotalQueries: 12,
        dnsCacheHits: 5,
        timelineEvents: const <KansoTimelineRow>[
          KansoTimelineRow(
            eventId: 7,
            compileGen: 3,
            ruleId: 11,
            tsUnixMs: 1700000001000,
            inboundProto: 'http-connect',
            targetDisplay: 'example.com:443',
            outboundLabel: 'YunYoo-DE-Xo',
            action: 'PROXY',
            bytesUp: 4096,
            bytesDown: 65536,
            endReason: 'closed',
            stages: <KansoWaterfallStage>[
              KansoWaterfallStage(label: 'TLS', durationMicros: 42500),
              KansoWaterfallStage(label: '传输', durationMicros: 120000),
            ],
          ),
        ],
        dnsQueries: const <KansoDnsEvent>[
          KansoDnsEvent(
            eventId: 3,
            tsUnixMs: 1700000000500,
            domain: 'example.com',
            qtype: 'A',
            cacheHit: true,
            latencyUs: 320,
            resultSummary: '198.18.0.2',
            failed: false,
          ),
        ],
        hourlyBuckets: const <KansoHourlyBucket>[
          KansoHourlyBucket(
            hourBucket: 472222,
            bytesUp: 102400,
            bytesDown: 2048000,
            connCount: 15,
            blockedCount: 2,
          ),
        ],
      ),
    );
    expect(store.storedBytes, isNotNull);
    expect(store.storedBytes!, greaterThan(0));

    final reopened = await KansoFileLocalStore.openAtFile(file);
    final snap = reopened.initialSnapshot;
    expect(snap, isNotNull);
    expect(snap!.runMode, KansoRunMode.global);
    expect(snap.activeNodeName, 'YunYoo-DE-Xo');
    expect(snap.nodes, hasLength(1));
    expect(snap.nodes.first.encryption, node.encryption);
    expect(snap.nodes.first.nodeJson, node.nodeJson);
    expect(snap.nodes.first.rttMs, 142);
    expect(snap.nodes.first.handshakeMs, 95);
    expect(snap.nodes.first.httpStatus, 204);
    expect(snap.nodes.first.downBps, 18 * 1024 * 1024);
    expect(snap.nodes.first.speedBytes, 12 * 1024 * 1024);
    expect(snap.nodes.first.lastTestedAt, testedAt);
    expect(snap.nodes.first.sparkline, <double>[180, 162, 142]);
    expect(snap.groups.first.selectedMember, 'YunYoo-DE-Xo');
    expect(snap.overrideRules.first.lane, KansoOverrideLane.globalPrepend);
    expect(snap.settings!.localMixedPort, 8890);
    expect(snap.settings!.allowLan, isTrue);
    expect(snap.totalUpBytes, 102400);
    expect(snap.totalDownBytes, 2048000);
    expect(snap.peakUpBps, 51200);
    expect(snap.peakDownBps, 1024000);
    expect(snap.dnsTotalQueries, 12);
    expect(snap.dnsCacheHits, 5);
    expect(snap.timelineEvents, hasLength(1));
    expect(snap.timelineEvents.first.targetDisplay, 'example.com:443');
    expect(snap.timelineEvents.first.stages, hasLength(2));
    expect(snap.timelineEvents.first.stages.first.label, 'TLS');
    expect(snap.dnsQueries, hasLength(1));
    expect(snap.dnsQueries.first.domain, 'example.com');
    expect(snap.dnsQueries.first.cacheHit, isTrue);
    expect(snap.hourlyBuckets, hasLength(1));
    expect(snap.hourlyBuckets.first.hourBucket, 472222);
    expect(reopened.storedBytes, equals(store.storedBytes));

    // Legacy schema v1 JSON loads cleanly with zeroed telemetry defaults.
    await file.writeAsString(
      '{"schemaVersion":1,"onboardingCompleted":true,"runMode":"rule","rulePreset":"bypassCn","nodes":[],"groups":[],"overrideRules":[]}',
    );
    final v1 = await KansoFileLocalStore.openAtFile(file);
    expect(v1.initialSnapshot, isNotNull);
    expect(v1.initialSnapshot!.onboardingCompleted, isTrue);
    expect(v1.initialSnapshot!.totalUpBytes, 0);
    expect(v1.initialSnapshot!.timelineEvents, isEmpty);

    // Corrupt file recovers gracefully to null instead of throwing.
    await file.writeAsString('{broken json');
    final recovered = await KansoFileLocalStore.openAtFile(file);
    expect(recovered.initialSnapshot, isNull);
  });
}
