import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:kanso_app/state/kanso_ip_info.dart';
import 'package:kanso_app/state/kanso_models.dart';
import 'package:kanso_app/state/kanso_providers.dart';

void main() {
  group('P2 skip_cert_verify detection and global enforcement', () {
    test('detects skip_cert_verify in TLS security spec and sanitizes when enforced', () {
      final rawJson = jsonEncode(<String, dynamic>{
        'name': 'HK-Insecure',
        'server': '1.2.3.4',
        'port': 443,
        'spec': <String, dynamic>{
          'protocol': <String, dynamic>{
            'Trojan': <String, dynamic>{'password': 'secret'},
          },
          'security': <String, dynamic>{
            'Tls': <String, dynamic>{
              'sni': 'example.com',
              'skip_cert_verify': true,
            },
          },
          'transport': <String, dynamic>{'Tcp': <String, dynamic>{}},
        },
      });

      final node = KansoProxyNode(
        endpointHashHex: 'abc123',
        displayName: 'HK-Insecure',
        protocol: 'trojan',
        security: 'tls',
        transport: 'tcp',
        server: '1.2.3.4',
        port: 443,
        nodeJson: rawJson,
      );

      expect(node.skipsCertVerify, isTrue);

      // When enforcement is disabled, original JSON passes through unchanged.
      expect(
        node.sanitizedNodeJson(enforceTlsCertVerify: false),
        equals(rawJson),
      );

      // When enforcement is enabled, skip_cert_verify is forced to false.
      final sanitized = node.sanitizedNodeJson(enforceTlsCertVerify: true);
      final parsed = jsonDecode(sanitized) as Map<String, dynamic>;
      final tls = ((parsed['spec'] as Map<String, dynamic>)['security']
          as Map<String, dynamic>)['Tls'] as Map<String, dynamic>;
      expect(tls['skip_cert_verify'], isFalse);
    });

    test('returns false for safe REALITY / verified TLS nodes', () {
      final safeJson = jsonEncode(<String, dynamic>{
        'name': 'JP-Reality',
        'server': '5.6.7.8',
        'port': 443,
        'spec': <String, dynamic>{
          'security': <String, dynamic>{
            'Reality': <String, dynamic>{'sni': 'www.microsoft.com'},
          },
        },
      });
      final node = KansoProxyNode(
        endpointHashHex: 'def456',
        displayName: 'JP-Reality',
        protocol: 'vless',
        security: 'reality',
        transport: 'tcp',
        server: '5.6.7.8',
        port: 443,
        nodeJson: safeJson,
      );
      expect(node.skipsCertVerify, isFalse);
    });
  });

  group('P3 KansoIpService anti-direct-fallback guard', () {
    test('refuses direct lookup when requireProxy is true and proxyPort is null', () async {
      final snap = await KansoIpService.fetch(
        proxyPort: null,
        requireProxy: true,
      );
      expect(snap.publicIp, isNull);
      expect(snap.error, contains('已阻止直连探测'));
    });

    test('masks IPv4 and IPv6 addresses cleanly', () {
      expect(KansoIpSnapshot.maskIp('203.0.113.42'), equals('203.0.•••.•••'));
      expect(KansoIpSnapshot.maskIp('2001:db8::1'), equals('2001:db8:••••'));
      expect(KansoIpSnapshot.maskIp(null), equals('—'));
    });
  });

  group('P3 KansoAppNotifier state, settings, overrides and history', () {
    test('updates security settings, run mode, and override rules cleanly', () {
      final container = ProviderContainer();
      addTearDown(container.dispose);

      final notifier = container.read(kansoAppProvider.notifier);

      // Default security settings
      expect(
        container.read(kansoAppProvider).settings.enforceTlsCertVerify,
        isFalse,
      );
      expect(
        container.read(kansoAppProvider).settings.iosStrictAllNetworks,
        isFalse,
      );

      // Toggle security settings
      notifier.updateSettings(
        (cur) => cur.copyWith(
          enforceTlsCertVerify: true,
          iosStrictAllNetworks: true,
          maxHistoryEvents: 5000,
        ),
      );
      final updated = container.read(kansoAppProvider).settings;
      expect(updated.enforceTlsCertVerify, isTrue);
      expect(updated.iosStrictAllNetworks, isTrue);
      expect(updated.maxHistoryEvents, equals(5000));

      // Run mode switch
      notifier.setRunMode(KansoRunMode.global);
      expect(container.read(kansoAppProvider).runMode, equals(KansoRunMode.global));
      notifier.setRunMode(KansoRunMode.direct);
      expect(container.read(kansoAppProvider).runMode, equals(KansoRunMode.direct));

      // Override rule add / delete
      notifier.addOverrideRule(
        KansoOverrideLane.globalPrepend,
        'DOMAIN-SUFFIX,openai.com,PROXY',
      );
      final afterAdd = container.read(kansoAppProvider).overrideRules;
      expect(afterAdd.length, equals(1));
      expect(afterAdd.first.ruleText, equals('DOMAIN-SUFFIX,openai.com,PROXY'));
      expect(afterAdd.first.lane, equals(KansoOverrideLane.globalPrepend));

      notifier.removeOverrideRule(afterAdd.first.id);
      expect(container.read(kansoAppProvider).overrideRules, isEmpty);
    });
  });
}
