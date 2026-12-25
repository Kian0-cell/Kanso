import 'dart:async';
import 'dart:io';

import 'package:flutter/foundation.dart';

import 'kanso_ip_info.dart';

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

  /// Domestic China direct-connectivity targets used when the proxy is
  /// disconnected, in Direct mode, or exiting through a China mainland IP.
  static const List<KansoServiceProbeResult> domesticTargets =
      <KansoServiceProbeResult>[
    KansoServiceProbeResult(
      id: 'baidu',
      label: '百度',
      url: 'https://www.baidu.com/',
    ),
    KansoServiceProbeResult(
      id: 'bilibili',
      label: '哔哩哔哩',
      url: 'https://www.bilibili.com/',
    ),
  ];

  /// Returns `true` if [ip] represents a mainland China exit IP.
  static bool isChinaIp(KansoIpSnapshot? ip) {
    if (ip == null) return false;
    final country = (ip.country ?? '').trim().toLowerCase();
    return country == 'cn' ||
        country == 'china' ||
        country.contains('china') ||
        country.contains('中国');
  }

  /// Real resident set size of the current Dart/Flutter process in bytes.
  static int? currentAppRssBytes() {
    if (kIsWeb) return null;
    try {
      return ProcessInfo.currentRss;
    } catch (_) {
      return null;
    }
  }

  /// Perform a real HTTP probe and return single-RTT keep-alive latency in ms
  /// (matching v2rayN / Clash real-delay methodology: warm up proxy + TLS
  /// handshake on request 1, then measure the steady-state RTT on request 2).
  /// When [proxyPort] is provided, routes explicitly through `127.0.0.1:<proxyPort>`.
  static Future<KansoServiceProbeResult> probe(
    KansoServiceProbeResult target, {
    int? proxyPort,
    Duration timeout = const Duration(seconds: 6),
  }) async {
    if (kIsWeb) {
      return target.copyWith(checking: false, failed: true);
    }
    HttpClient? client;
    try {
      client = HttpClient()
        ..connectionTimeout = timeout
        ..idleTimeout = const Duration(seconds: 5);
      if (proxyPort != null && proxyPort > 0) {
        client.findProxy = (_) => 'PROXY 127.0.0.1:$proxyPort';
      }
      final uri = Uri.parse(target.url);

      // Stage 1: warm up TCP + proxy CONNECT + TLS handshake on persistent conn.
      final warmSw = Stopwatch()..start();
      final req1 = await client.headUrl(uri).timeout(timeout);
      req1.persistentConnection = true;
      req1.followRedirects = true;
      req1.maxRedirects = 3;
      final res1 = await req1.close().timeout(timeout);
      await res1.drain<void>().timeout(timeout);
      warmSw.stop();
      if (res1.statusCode < 200 || res1.statusCode >= 500) {
        return target.copyWith(checking: false, failed: true);
      }

      // Stage 2: measure true single-RTT over the already-warmed keep-alive conn.
      try {
        final rttSw = Stopwatch()..start();
        final req2 = await client.headUrl(uri).timeout(timeout);
        req2.persistentConnection = true;
        req2.followRedirects = true;
        req2.maxRedirects = 3;
        final res2 = await req2.close().timeout(timeout);
        await res2.drain<void>().timeout(timeout);
        rttSw.stop();
        if (res2.statusCode >= 200 && res2.statusCode < 500) {
          return target.copyWith(
            rttMs: rttSw.elapsedMilliseconds.clamp(1, 99999),
            checking: false,
            failed: false,
          );
        }
      } catch (_) {
        // Fallback to stage-1 latency if upstream closed keep-alive early.
      }

      return target.copyWith(
        rttMs: warmSw.elapsedMilliseconds.clamp(1, 99999),
        checking: false,
        failed: false,
      );
    } catch (_) {
      return target.copyWith(checking: false, failed: true);
    } finally {
      client?.close(force: true);
    }
  }
}
