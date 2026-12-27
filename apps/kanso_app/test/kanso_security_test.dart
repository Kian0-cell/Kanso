import 'package:flutter_test/flutter_test.dart';
import 'package:kanso_app/app/kanso_updater.dart';

void main() {
  group('Updater URL allowlist & SHA-256 verification helpers', () {
    test('allows official GitHub HTTPS release hosts', () {
      expect(
        isAllowedKansoUpdateUri(
          Uri.parse(
            'https://github.com/Kian0-cell/Kanso/releases/download/v0.1.35/Kanso-Windows-x64-Setup.exe',
          ),
        ),
        isTrue,
      );
      expect(
        isAllowedKansoUpdateUri(
          Uri.parse(
            'https://objects.githubusercontent.com/github-production-release-asset/foo.exe',
          ),
        ),
        isTrue,
      );
      expect(
        isAllowedKansoUpdateUri(
          Uri.parse(
            'https://release-assets.githubusercontent.com/asset/bar.sha256',
          ),
        ),
        isTrue,
      );
    });

    test('blocks cleartext HTTP, lookalike domains, and credentialed URLs', () {
      expect(
        isAllowedKansoUpdateUri(
          Uri.parse('http://github.com/Kian0-cell/Kanso/releases/latest'),
        ),
        isFalse,
      );
      expect(
        isAllowedKansoUpdateUri(
          Uri.parse('https://evil-github.com/payload.exe'),
        ),
        isFalse,
      );
      expect(
        isAllowedKansoUpdateUri(
          Uri.parse('https://github.com.attacker.tld/payload.exe'),
        ),
        isFalse,
      );
      expect(
        isAllowedKansoUpdateUri(
          Uri.parse('https://user:pass@github.com/payload.exe'),
        ),
        isFalse,
      );
    });

    test('parses sha256sum sidecar format cleanly', () {
      const hash =
          '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
      expect(
        parseKansoSha256Text('${hash.toUpperCase()}  Kanso-Windows-x64-Setup.exe\n'),
        equals(hash),
      );
      expect(parseKansoSha256Text('not-a-valid-sha256'), isNull);
    });
  });
}
