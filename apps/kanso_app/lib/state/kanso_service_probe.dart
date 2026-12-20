import 'dart:async';
import 'dart:io';

import 'package:flutter/foundation.dart';

/// Result of a real HTTP reachability/latency probe.
@immutable
class KansoServiceProbeResult {
  const KansoServiceProbeResult({
    required this.id,
    required this.label,
    required this.url,
    this.rttMs,
    this.checking = false,
    this.failed = false,
  });

  final String id;
  final String label;
  final String url;
  final int? rttMs;
  final bool checking;
  final bool failed;

  KansoServiceProbeResult copyWith({
    int? rttMs,
    bool? checking,
    bool? failed,
  }) {
    return KansoServiceProbeResult(
      id: id,
      label: label,
      url: url,
      rttMs: rttMs,
      checking: checking ?? this.checking,
      failed: failed ?? this.failed,
    );
  }
}

/// Real connectivity & memory telemetry helpers (zero fabricated numbers).
class KansoTelemetryService {
  KansoTelemetryService._();

  static const List<KansoServiceProbeResult> defaultTargets =
      <KansoServiceProbeResult>[
    KansoServiceProbeResult(
      id: 'google',
      label: 'Google',
      url: 'https://www.google.com/generate_204',
    ),
    KansoServiceProbeResult(
      id: 'github',
      label: 'GitHub',
      url: 'https://github.com/robots.txt',
    ),
  ];

  /// Real resident set size of the current Dart/Flutter process in bytes.
  static int? currentAppRssBytes() {
    if (kIsWeb) return null;
    try {
      return ProcessInfo.currentRss;
    } catch (_) {
      return null;
    }
  }

  /// Perform a real HTTP HEAD/GET probe and return measured round-trip ms.
  static Future<KansoServiceProbeResult> probe(
    KansoServiceProbeResult target, {
    Duration timeout = const Duration(seconds: 4),
  }) async {
    if (kIsWeb) {
      return target.copyWith(checking: false, failed: true);
    }
    HttpClient? client;
    final sw = Stopwatch()..start();
    try {
      client = HttpClient()..connectionTimeout = timeout;
      final req = await client.getUrl(Uri.parse(target.url)).timeout(timeout);
      req.followRedirects = true;
      req.maxRedirects = 3;
      final res = await req.close().timeout(timeout);
      await res.drain<void>().timeout(timeout);
      sw.stop();
      if (res.statusCode >= 200 && res.statusCode < 500) {
        return target.copyWith(
          rttMs: sw.elapsedMilliseconds,
          checking: false,
          failed: false,
        );
      }
      return target.copyWith(checking: false, failed: true);
    } catch (_) {
      return target.copyWith(checking: false, failed: true);
    } finally {
      client?.close(force: true);
    }
  }
}
