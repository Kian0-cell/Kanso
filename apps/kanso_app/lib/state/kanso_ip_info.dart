import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';

/// Real public & local network IP snapshot (zero fabricated values).
@immutable
class KansoIpSnapshot {
  const KansoIpSnapshot({
    this.publicIp,
    this.country,
    this.city,
    this.isp,
    this.localIp,
    this.checkedAt,
    this.error,
  });

  final String? publicIp;
  final String? country;
  final String? city;
  final String? isp;
  final String? localIp;
  final DateTime? checkedAt;
  final String? error;

  String get locationLabel {
    final parts = <String>[
      if (country != null && country!.isNotEmpty) country!,
      if (city != null && city!.isNotEmpty) city!,
    ];
    return parts.isEmpty ? '—' : parts.join(' · ');
  }

  /// Partially mask an IPv4/IPv6 string for privacy screenshots.
  static String maskIp(String? raw) {
    if (raw == null || raw.isEmpty) return '—';
    if (raw.contains('.')) {
      final segs = raw.split('.');
      if (segs.length == 4) {
        return '${segs[0]}.${segs[1]}.•••.•••';
      }
    }
    if (raw.contains(':')) {
      final segs = raw.split(':');
      if (segs.length >= 2) {
        return '${segs[0]}:${segs[1]}:••••';
      }
    }
    return '••••';
  }
}

/// Real IP resolver querying local NIC addresses + public IP endpoint with short timeout.
/// Fails gracefully with clear error state instead of fabricating fake data.
class KansoIpService {
  KansoIpService._();

  static Future<String?> _fetchLocalIpv4() async {
    if (kIsWeb) return null;
    try {
      final interfaces = await NetworkInterface.list(
        type: InternetAddressType.IPv4,
        includeLoopback: false,
      );
      for (final iface in interfaces) {
        for (final addr in iface.addresses) {
          if (!addr.isLoopback && !addr.address.startsWith('169.254.')) {
            return addr.address;
          }
        }
      }
    } catch (_) {
      // Ignore interface enumeration errors on restricted sandboxes.
    }
    return null;
  }

  static Future<KansoIpSnapshot> fetch({
    int? proxyPort,
    bool requireProxy = false,
    Duration timeout = const Duration(seconds: 6),
  }) async {
    final localIp = await _fetchLocalIpv4();
    if (kIsWeb) {
      return KansoIpSnapshot(
        localIp: localIp,
        checkedAt: DateTime.now(),
        error: 'Web 环境不支持直查',
      );
    }
    if (requireProxy && (proxyPort == null || proxyPort <= 0)) {
      return KansoIpSnapshot(
        localIp: localIp,
        checkedAt: DateTime.now(),
        error: '代理尚未就绪，已阻止直连探测',
      );
    }

    HttpClient? client;
    try {
      client = HttpClient()..connectionTimeout = timeout;
      if (proxyPort != null && proxyPort > 0) {
        client.findProxy = (_) => 'PROXY 127.0.0.1:$proxyPort';
      }
      final req = await client
          .getUrl(Uri.parse('https://ipwho.is/'))
          .timeout(timeout);
      req.headers.set(HttpHeaders.acceptHeader, 'application/json');
      final res = await req.close().timeout(timeout);
      if (res.statusCode != 200) {
        return KansoIpSnapshot(
          localIp: localIp,
          checkedAt: DateTime.now(),
          error: 'HTTP ${res.statusCode}',
        );
      }
      final body = await res.transform(utf8.decoder).join().timeout(timeout);
      final map = jsonDecode(body);
      if (map is! Map<String, dynamic>) {
        return KansoIpSnapshot(
          localIp: localIp,
          checkedAt: DateTime.now(),
          error: '响应格式异常',
        );
      }
      final success = map['success'];
      if (success is bool && !success) {
        return KansoIpSnapshot(
          localIp: localIp,
          checkedAt: DateTime.now(),
          error: (map['message'] as String?) ?? '查询失败',
        );
      }
      final conn = map['connection'];
      final isp = conn is Map<String, dynamic>
          ? (conn['isp'] as String?) ?? (conn['org'] as String?)
          : null;
      return KansoIpSnapshot(
        publicIp: map['ip'] as String?,
        country: map['country'] as String?,
        city: map['city'] as String?,
        isp: isp,
        localIp: localIp,
        checkedAt: DateTime.now(),
      );
    } on TimeoutException {
      return KansoIpSnapshot(
        localIp: localIp,
        checkedAt: DateTime.now(),
        error: '连接超时',
      );
    } on SocketException {
      return KansoIpSnapshot(
        localIp: localIp,
        checkedAt: DateTime.now(),
        error: '网络不可达',
      );
    } catch (_) {
      return KansoIpSnapshot(
        localIp: localIp,
        checkedAt: DateTime.now(),
        error: '无法获取出口 IP',
      );
    } finally {
      client?.close(force: true);
    }
  }
}
