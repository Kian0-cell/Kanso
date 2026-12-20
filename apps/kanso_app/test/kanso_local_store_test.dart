import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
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

    const node = KansoProxyNode(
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
    );
    await store.save(
      const KansoPersistedSnapshot(
        onboardingCompleted: true,
        runMode: KansoRunMode.global,
        rulePreset: KansoRulePreset.bypassCn,
        activeNodeName: 'YunYoo-DE-Xo',
        nodes: <KansoProxyNode>[node],
        groups: <KansoProxyGroup>[
          KansoProxyGroup(
            name: 'PROXY',
            kind: 'select',
            memberCount: 1,
            selectedMember: 'YunYoo-DE-Xo',
          ),
        ],
        overrideRules: <KansoOverrideRuleItem>[
          KansoOverrideRuleItem(
            id: 'ov_1',
            lane: KansoOverrideLane.globalPrepend,
            ruleText: 'DOMAIN-SUFFIX,example.com,DIRECT',
          ),
        ],
        settings: KansoSettingsState(localMixedPort: 8890, allowLan: true),
      ),
    );

    final reopened = await KansoFileLocalStore.openAtFile(file);
    final snap = reopened.initialSnapshot;
    expect(snap, isNotNull);
    expect(snap!.runMode, KansoRunMode.global);
    expect(snap.activeNodeName, 'YunYoo-DE-Xo');
    expect(snap.nodes, hasLength(1));
    expect(snap.nodes.first.encryption, node.encryption);
    expect(snap.nodes.first.nodeJson, node.nodeJson);
    expect(snap.groups.first.selectedMember, 'YunYoo-DE-Xo');
    expect(snap.overrideRules.first.lane, KansoOverrideLane.globalPrepend);
    expect(snap.settings!.localMixedPort, 8890);
    expect(snap.settings!.allowLan, isTrue);

    // Corrupt file recovers gracefully to null instead of throwing.
    await file.writeAsString('{broken json');
    final recovered = await KansoFileLocalStore.openAtFile(file);
    expect(recovered.initialSnapshot, isNull);
  });
}
