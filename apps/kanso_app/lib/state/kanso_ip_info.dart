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
    this.ipTypeLabel,
    this.ipOriginLabel,
    this.isDatacenter = false,
    this.asnCode,
    this.checkedAt,
    this.error,
  });

  final String? publicIp;
  final String? country;
  final String? city;
  final String? isp;
  final String? localIp;
  /// Real network class label derived from ASN/company intelligence (`家宽` / `机房` / `商宽` / `移动` / `教育网`).
  final String? ipTypeLabel;
  /// Real IP registration match (`原生` when ASN country matches geo country, `广播` when announced cross-region).
  final String? ipOriginLabel;
  final bool isDatacenter;
  final String? asnCode;
  final DateTime? checkedAt;
  final String? error;

  /// Compact badge text combining detected type and origin (e.g. `家宽 · 原生`, `机房 · 广播`).
  String? get ipAttributeBadge {
    final parts = <String>[
      if (ipTypeLabel != null && ipTypeLabel!.isNotEmpty) ipTypeLabel!,
      if (ipOriginLabel != null && ipOriginLabel!.isNotEmpty) ipOriginLabel!,
    ];
    return parts.isEmpty ? null : parts.join(' · ');
  }

  /// Parse an `ip-api.com` JSON response (`fields=status,country,countryCode,city,isp,org,as,asname,mobile,proxy,hosting,query`)
  /// into an honest [KansoIpSnapshot] with real network type (`机房` / `移动网络` / `家庭宽带` / `商宽`).
  static KansoIpSnapshot? parseIpApiCom(
    Map<String, dynamic> map, {
    String? localIp,
  }) {
    if (map['status'] != 'success') return null;
    final ip = (map['query'] as String?)?.trim();
    if (ip == null || ip.isEmpty) return null;

    final isHosting = map['hosting'] == true;
    final isMobile = map['mobile'] == true;
    final isProxy = map['proxy'] == true;
    final isp = (map['isp'] as String?)?.trim();
    final org = (map['org'] as String?)?.trim();
    final asRaw = (map['as'] as String?)?.trim();
    final asnCode =
        (asRaw != null && asRaw.isNotEmpty) ? asRaw.split(' ').first : null;

    final combined = '${isp ?? ''} ${org ?? ''} ${asRaw ?? ''}'.toLowerCase();
    final looksHosting = isHosting ||
        isProxy ||
        const <String>[
          'cloud',
          'hosting',
          'datacenter',
          'data center',
          'vps',
          'server',
          'digitalocean',
          'amazon',
          'aws',
          'google llc',
          'oracle',
          'vultr',
          'linode',
          'hetzner',
          'ovh',
          'choopa',
          'cloudflare',
          'akamai',
          'fastly',
          'racknerd',
          'dmit',
          'misaka',
          'yunyoo',
          'alibaba',
          'tencent',
          'microsoft corporation',
        ].any(combined.contains);

    final looksResidentialIsp = const <String>[
      'china telecom',
      'china unicom',
      'china mobile',
      'chinanet',
      'chinatelecom',
      'cmnet',
      'telecom',
      'broadband',
      'communications',
      'comcast',
      'verizon',
      'at&t',
      'spectrum',
      'ntt',
      'kddi',
      'softbank',
      'pccw',
      'hkt',
      'chunghwa',
      'singtel',
      'starhub',
      'vodafone',
      'orange',
      'virgin media',
      'telstra',
    ].any(combined.contains);

    final String typeLabel;
    final bool datacenter;
    if (looksHosting) {
      typeLabel = isProxy ? '机房 · 代理' : '机房';
      datacenter = true;
    } else if (isMobile) {
      typeLabel = '移动网络';
      datacenter = false;
    } else if (looksResidentialIsp) {
      typeLabel = '家庭宽带';
      datacenter = false;
    } else {
      typeLabel = '商宽';
      datacenter = false;
    }

    final originLabel = (!datacenter && !isProxy) ? '原生' : null;

    return KansoIpSnapshot(
      publicIp: ip,
      country: (map['country'] as String?)?.trim(),
      city: (map['city'] as String?)?.trim(),
      isp: (isp != null && isp.isNotEmpty) ? isp : org,
      localIp: localIp,
      ipTypeLabel: typeLabel,
      ipOriginLabel: originLabel,
      isDatacenter: datacenter,
      asnCode: asnCode,
      checkedAt: DateTime.now(),
    );
  }

  /// Parse an `api.ipapi.is` JSON response (supports both paid nested schema and free flat schema).
  static KansoIpSnapshot? parseIpApiIs(
    Map<String, dynamic> map, {
    String? localIp,
  }) {
    final ip = (map['ip'] as String?)?.trim();
    if (ip == null || ip.isEmpty) return null;

    final loc = map['location'] is Map<String, dynamic>
        ? map['location'] as Map<String, dynamic>
        : const <String, dynamic>{};
    final asn = map['asn'] is Map<String, dynamic>
        ? map['asn'] as Map<String, dynamic>
        : const <String, dynamic>{};
    final company = map['company'] is Map<String, dynamic>
        ? map['company'] as Map<String, dynamic>
        : const <String, dynamic>{};

    final isDc = map['is_datacenter'] == true;
    final isMobile = map['is_mobile'] == true;
    final compType = ((company['type'] as String?) ?? (asn['type'] as String?) ?? '')
        .trim()
        .toLowerCase();

    String? typeLabel;
    if (isDc || compType == 'hosting') {
      typeLabel = '机房';
    } else if (isMobile) {
      typeLabel = '移动网络';
    } else if (compType == 'isp') {
      typeLabel = '家庭宽带';
    } else if (compType == 'business') {
      typeLabel = '商宽';
    } else if (compType == 'education') {
      typeLabel = '教育网';
    } else if (compType == 'government') {
      typeLabel = '政企网';
    }

    final geoCc = ((loc['country_code'] as String?) ?? '').trim().toUpperCase();
    final asnCc = ((asn['country'] as String?) ?? '').trim().toUpperCase();
    String? originLabel;
    if (geoCc.isNotEmpty && asnCc.isNotEmpty) {
      originLabel = geoCc == asnCc ? '原生' : '广播';
    }

    final asnNum = asn['asn'];
    final asnCode = asnNum != null
        ? 'AS$asnNum'
        : (map['asn'] is String ? (map['asn'] as String).split(' ').first : null);
    final ispName = (asn['org'] as String?) ??
        (company['name'] as String?) ??
        (map['company'] is String ? map['company'] as String : null) ??
        (asn['descr'] as String?);
    final country = (loc['country'] as String?) ??
        (map['country'] is String ? map['country'] as String : null);
    final city = (loc['city'] as String?) ??
        (map['city'] is String ? map['city'] as String : null);

    return KansoIpSnapshot(
      publicIp: ip,
      country: country,
      city: city,
      isp: ispName,
      localIp: localIp,
      ipTypeLabel: typeLabel,
      ipOriginLabel: originLabel,
      isDatacenter: isDc || compType == 'hosting',
      asnCode: asnCode,
      checkedAt: DateTime.now(),
    );
  }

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
      final isProxied = proxyPort != null && proxyPort > 0;
      if (isProxied) {
        client.findProxy = (_) => 'PROXY 127.0.0.1:$proxyPort';
      }

      Future<KansoIpSnapshot?> queryIpApiIsHttps() async {
        try {
          final req = await client!
              .getUrl(Uri.parse('https://api.ipapi.is/'))
              .timeout(timeout);
          req.headers.set(HttpHeaders.acceptHeader, 'application/json');
          final res = await req.close().timeout(timeout);
          if (res.statusCode != 200) return null;
          final body =
              await res.transform(utf8.decoder).join().timeout(timeout);
          final map = jsonDecode(body);
          if (map is! Map<String, dynamic>) return null;
          return KansoIpSnapshot.parseIpApiIs(map, localIp: localIp);
        } catch (_) {
          return null;
        }
      }

      Future<KansoIpSnapshot?> queryIpWhoIsHttps() async {
        try {
          final req = await client!
              .getUrl(Uri.parse('https://ipwho.is/'))
              .timeout(timeout);
          req.headers.set(HttpHeaders.acceptHeader, 'application/json');
          final res = await req.close().timeout(timeout);
          if (res.statusCode != 200) return null;
          final body =
              await res.transform(utf8.decoder).join().timeout(timeout);
          final map = jsonDecode(body);
          if (map is! Map<String, dynamic>) return null;
          final success = map['success'];
          if (success is bool && !success) return null;
          final conn = map['connection'];
          final isp = conn is Map<String, dynamic>
              ? (conn['isp'] as String?) ?? (conn['org'] as String?)
              : null;
          final asnVal = conn is Map<String, dynamic> ? conn['asn'] : null;
          return KansoIpSnapshot(
            publicIp: map['ip'] as String?,
            country: map['country'] as String?,
            city: map['city'] as String?,
            isp: isp,
            localIp: localIp,
            asnCode: asnVal != null ? 'AS$asnVal' : null,
            checkedAt: DateTime.now(),
          );
        } catch (_) {
          return null;
        }
      }

      Future<KansoIpSnapshot?> queryIpApiComHttp() async {
        try {
          final req = await client!
              .getUrl(
                Uri.parse(
                  'http://ip-api.com/json/?fields=status,country,countryCode,city,isp,org,as,asname,mobile,proxy,hosting,query',
                ),
              )
              .timeout(timeout);
          req.headers.set(HttpHeaders.acceptHeader, 'application/json');
          final res = await req.close().timeout(timeout);
          if (res.statusCode != 200) return null;
          final body =
              await res.transform(utf8.decoder).join().timeout(timeout);
          final map = jsonDecode(body);
          if (map is! Map<String, dynamic>) return null;
          return KansoIpSnapshot.parseIpApiCom(map, localIp: localIp);
        } catch (_) {
          return null;
        }
      }

      // 1) Primary (HTTPS): api.ipapi.is — encrypted TLS + datacenter/residential/mobile
      //    and native/broadcast classification.
      final primary = await queryIpApiIsHttps();
      if (primary != null) return primary;

      // 2) Secondary (HTTPS): ipwho.is — encrypted TLS fallback.
      final secondary = await queryIpWhoIsHttps();
      if (secondary != null) return secondary;

      // 3) Tertiary fallback: only use cleartext ip-api.com when traffic is already
      //    inside the encrypted proxy tunnel (never send cleartext HTTP over local ISP).
      if (isProxied) {
        final proxiedFallback = await queryIpApiComHttp();
        if (proxiedFallback != null) return proxiedFallback;
      }

      return KansoIpSnapshot(
        localIp: localIp,
        checkedAt: DateTime.now(),
        error: '无法获取出口 IP（HTTPS 探测失败）',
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
