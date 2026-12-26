import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:material_ui/material_ui.dart';
import 'package:package_info_plus/package_info_plus.dart';

import '../design/kanso_design.dart';

/// Metadata parsed from GitHub Releases API (`releases/latest`).
class KansoReleaseInfo {
  const KansoReleaseInfo({
    required this.tagName,
    required this.version,
    required this.body,
    required this.htmlUrl,
    this.assetName,
    this.downloadUrl,
    this.assetSizeBytes,
  });

  final String tagName;
  final String version;
  final String body;
  final String htmlUrl;
  final String? assetName;
  final String? downloadUrl;
  final int? assetSizeBytes;
}

/// Compare two dotted SemVer strings (`0.1.12` vs `0.1.13`). Returns `true` if
/// [remote] is strictly newer than [local].
bool isKansoVersionNewer(String local, String remote) {
  List<int> parse(String raw) {
    final cleaned = raw.trim().replaceFirst(RegExp(r'^[vV]'), '');
    final core = cleaned.split(RegExp(r'[+-]')).first;
    return core
        .split('.')
        .map((p) => int.tryParse(p) ?? 0)
        .toList(growable: false);
  }

  final a = parse(local);
  final b = parse(remote);
  final maxLen = a.length > b.length ? a.length : b.length;
  for (var i = 0; i < maxLen; i++) {
    final av = i < a.length ? a[i] : 0;
    final bv = i < b.length ? b[i] : 0;
    if (bv != av) return bv > av;
  }
  return false;
}

/// Probe whether a local TCP port on 127.0.0.1 is actively accepting connections.
Future<bool> _isLocalPortOpen(int port) async {
  try {
    final sock = await Socket.connect(
      InternetAddress.loopbackIPv4,
      port,
      timeout: const Duration(milliseconds: 180),
    );
    await sock.close();
    return true;
  } catch (_) {
    return false;
  }
}

/// Read active Windows system HTTP proxy from Internet Settings registry.
Future<String?> _readWindowsSystemProxy() async {
  if (kIsWeb || !Platform.isWindows) return null;
  try {
    final res = await Process.run(
      'reg',
      const <String>[
        'query',
        r'HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings',
      ],
    ).timeout(const Duration(seconds: 2));
    if (res.exitCode != 0) return null;
    final out = res.stdout.toString();
    final enabledMatch = RegExp(r'ProxyEnable\s+REG_DWORD\s+0x([0-9a-fA-F]+)')
        .firstMatch(out);
    if (enabledMatch == null || int.tryParse(enabledMatch.group(1)!, radix: 16) == 0) {
      return null;
    }
    final serverMatch =
        RegExp(r'ProxyServer\s+REG_SZ\s+([^\r\n]+)').firstMatch(out);
    final raw = serverMatch?.group(1)?.trim();
    if (raw == null || raw.isEmpty) return null;
    // Handle both `127.0.0.1:7890` and `http=127.0.0.1:7890;https=127.0.0.1:7890`.
    if (raw.contains('=')) {
      for (final part in raw.split(';')) {
        final kv = part.trim().split('=');
        if (kv.length == 2 &&
            (kv[0].toLowerCase() == 'https' || kv[0].toLowerCase() == 'http')) {
          final hostPort = kv[1].trim();
          if (hostPort.isNotEmpty) return hostPort;
        }
      }
      return null;
    }
    return raw.replaceFirst(RegExp(r'^https?://'), '');
  } catch (_) {
    return null;
  }
}

/// Create an [HttpClient] that automatically routes through Kanso's active
/// local mixed proxy or the Windows system proxy (with direct fallback).
Future<HttpClient> _createUpdaterHttpClient({
  int localProxyPort = 7890,
  Duration connectionTimeout = const Duration(seconds: 25),
}) async {
  String? proxyHostPort;
  if (await _isLocalPortOpen(localProxyPort)) {
    proxyHostPort = '127.0.0.1:$localProxyPort';
  } else {
    proxyHostPort = await _readWindowsSystemProxy();
  }

  final client = HttpClient()..connectionTimeout = connectionTimeout;
  if (proxyHostPort != null && proxyHostPort.isNotEmpty) {
    final spec = 'PROXY $proxyHostPort; DIRECT';
    client.findProxy = (_) => spec;
  } else {
    client.findProxy = HttpClient.findProxyFromEnvironment;
  }
  return client;
}

String _formatUpdaterError(Object error) {
  final raw = error.toString();
  if (error is TimeoutException ||
      raw.contains('timed out') ||
      raw.contains('Connection refused') ||
      raw.contains('Failed host lookup')) {
    return '连接 GitHub 超时或受限，请先开启代理（或检查网络）后重试。';
  }
  return raw;
}

/// Fetch the latest GitHub Release for `Kian0-cell/Kanso`.
Future<KansoReleaseInfo> fetchLatestKansoRelease({
  int localProxyPort = 7890,
}) async {
  final client = await _createUpdaterHttpClient(
    localProxyPort: localProxyPort,
    connectionTimeout: const Duration(seconds: 15),
  );
  try {
    final uri = Uri.parse(
      'https://api.github.com/repos/Kian0-cell/Kanso/releases/latest',
    );
    final req = await client.getUrl(uri);
    req.headers.set(HttpHeaders.acceptHeader, 'application/vnd.github+json');
    req.headers.set(HttpHeaders.userAgentHeader, 'Kanso-Updater');
    final resp = await req.close().timeout(const Duration(seconds: 20));
    if (resp.statusCode != 200) {
      throw HttpException('GitHub API 返回 HTTP ${resp.statusCode}');
    }
    final text = await resp.transform(utf8.decoder).join();
    final json = jsonDecode(text);
    if (json is! Map) {
      throw const FormatException('Release 响应格式无效');
    }
    final tag = (json['tag_name'] as String? ?? '').trim();
    final ver = tag.replaceFirst(RegExp(r'^[vV]'), '');
    final body = (json['body'] as String? ?? '').trim();
    final htmlUrl = (json['html_url'] as String? ??
            'https://github.com/Kian0-cell/Kanso/releases')
        .trim();

    String? assetName;
    String? downloadUrl;
    int? assetSize;
    final assets = json['assets'];
    if (assets is List) {
      // Prefer Windows Setup Installer `.exe` (seamless silent update), fallback to portable `.zip`.
      Map<Object?, Object?>? picked;
      for (final raw in assets) {
        if (raw is! Map) continue;
        final name = (raw['name'] as String? ?? '').toLowerCase();
        if (name.contains('windows') &&
            (name.endsWith('.exe') || name.endsWith('.zip'))) {
          picked = raw;
          if (name.endsWith('.exe')) break;
        }
      }
      if (picked != null) {
        assetName = picked['name'] as String?;
        downloadUrl = picked['browser_download_url'] as String?;
        final sz = picked['size'];
        if (sz is int) assetSize = sz;
      }
    }

    return KansoReleaseInfo(
      tagName: tag.isEmpty ? 'unknown' : tag,
      version: ver.isEmpty ? '0.0.0' : ver,
      body: body.isEmpty ? '暂无更新说明。' : body,
      htmlUrl: htmlUrl,
      assetName: assetName,
      downloadUrl: downloadUrl,
      assetSizeBytes: assetSize,
    );
  } finally {
    client.close(force: true);
  }
}

/// Download a Windows release asset with progress callback, write a detached
/// PowerShell self-updater script, launch it, and exit so files can replace.
Future<void> downloadAndRestartWindowsUpdate({
  required KansoReleaseInfo release,
  required void Function(double progress, int received, int total) onProgress,
}) async {
  if (kIsWeb || !Platform.isWindows) {
    throw UnsupportedError('当前平台不支持在线覆盖更新，请前往 Release 页面手动下载');
  }
  final url = release.downloadUrl;
  final name = release.assetName ?? 'kanso_update.zip';
  if (url == null || url.isEmpty) {
    throw StateError('该版本未找到 Windows 构建产物');
  }

  final updateDir = Directory(
    '${Directory.systemTemp.path}${Platform.pathSeparator}kanso_update_${DateTime.now().millisecondsSinceEpoch}',
  );
  await updateDir.create(recursive: true);
  final outFile = File('${updateDir.path}${Platform.pathSeparator}$name');

  final client = await _createUpdaterHttpClient(
    connectionTimeout: const Duration(seconds: 25),
  );
  try {
    final req = await client.getUrl(Uri.parse(url));
    req.followRedirects = true;
    req.maxRedirects = 8;
    req.headers.set(HttpHeaders.userAgentHeader, 'Kanso-Updater');
    final resp = await req.close().timeout(const Duration(seconds: 120));
    if (resp.statusCode != 200) {
      throw HttpException('下载失败：HTTP ${resp.statusCode}');
    }
    final total = resp.contentLength > 0
        ? resp.contentLength
        : (release.assetSizeBytes ?? 0);
    final sink = outFile.openWrite();
    var received = 0;
    try {
      await for (final chunk in resp) {
        sink.add(chunk);
        received += chunk.length;
        final ratio =
            total > 0 ? (received / total).clamp(0.0, 1.0) : 0.0;
        onProgress(ratio, received, total);
      }
    } finally {
      await sink.flush();
      await sink.close();
    }
  } finally {
    client.close(force: true);
  }

  final isSetupExe =
      name.toLowerCase().contains('setup') && name.toLowerCase().endsWith('.exe');
  if (isSetupExe) {
    // Launch Inno Setup installer in silent progress mode; it automatically
    // closes this process, replaces binaries, and relaunches the new version.
    await Process.start(
      outFile.path,
      const <String>[
        '/SILENT',
        '/CLOSEAPPLICATIONS',
        '/RESTARTAPPLICATIONS',
      ],
      mode: ProcessStartMode.detached,
    );
    exit(0);
  }

  final currentExe = Platform.resolvedExecutable;
  final installDir = File(currentExe).parent.path;
  final currentPid = pid;
  final scriptFile = File(
    '${updateDir.path}${Platform.pathSeparator}apply_update.ps1',
  );
  final isZip = name.toLowerCase().endsWith('.zip');
  final psPath = outFile.path.replaceAll("'", "''");
  final psInstallDir = installDir.replaceAll("'", "''");
  final psExe = currentExe.replaceAll("'", "''");
  final psExtractDir =
      '${updateDir.path}${Platform.pathSeparator}extracted'.replaceAll("'", "''");

  final script = isZip
      ? '''
Start-Sleep -Milliseconds 600
try { Wait-Process -Id $currentPid -Timeout 15 -ErrorAction SilentlyContinue } catch {}
Expand-Archive -Path '$psPath' -DestinationPath '$psExtractDir' -Force
\$src = Get-ChildItem -Path '$psExtractDir' -Recurse -Filter 'kanso_app.exe' | Select-Object -First 1
if (\$src) {
  Copy-Item -Path (Join-Path \$src.DirectoryName '*') -Destination '$psInstallDir' -Recurse -Force
} else {
  Copy-Item -Path (Join-Path '$psExtractDir' '*') -Destination '$psInstallDir' -Recurse -Force
}
Start-Process -FilePath '$psExe'
'''
      : '''
Start-Sleep -Milliseconds 600
try { Wait-Process -Id $currentPid -Timeout 15 -ErrorAction SilentlyContinue } catch {}
Copy-Item -Path '$psPath' -Destination '$psExe' -Force
Start-Process -FilePath '$psExe'
''';

  await scriptFile.writeAsString(script, flush: true);
  await Process.start(
    'powershell.exe',
    <String>[
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-WindowStyle',
      'Hidden',
      '-File',
      scriptFile.path,
    ],
    mode: ProcessStartMode.detached,
  );
  exit(0);
}

/// Compact anchored popover card displaying latest release notes, download
/// progress, and a one-click Update & Restart button.
class KansoUpdateCard extends StatefulWidget {
  const KansoUpdateCard({
    super.key,
    required this.onHasUpdate,
  });

  final ValueChanged<bool> onHasUpdate;

  @override
  State<KansoUpdateCard> createState() => _KansoUpdateCardState();
}

class _KansoUpdateCardState extends State<KansoUpdateCard> {
  String _currentVersion = '';
  KansoReleaseInfo? _release;
  String? _error;
  bool _checking = true;
  bool _downloading = false;
  double _progress = 0;
  int _received = 0;
  int _total = 0;

  @override
  void initState() {
    super.initState();
    unawaited(_check());
  }

  Future<void> _check() async {
    setState(() {
      _checking = true;
      _error = null;
    });
    try {
      final info = await PackageInfo.fromPlatform();
      final current = info.version;
      final rel = await fetchLatestKansoRelease();
      final hasUpdate = isKansoVersionNewer(current, rel.version);
      widget.onHasUpdate(hasUpdate);
      if (!mounted) return;
      setState(() {
        _currentVersion = current;
        _release = rel;
        _checking = false;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _error = '检查更新失败：${_formatUpdaterError(e)}';
        _checking = false;
      });
    }
  }

  Future<void> _startUpdate() async {
    final rel = _release;
    if (rel == null || _downloading) return;
    setState(() {
      _downloading = true;
      _error = null;
      _progress = 0;
      _received = 0;
      _total = rel.assetSizeBytes ?? 0;
    });
    try {
      await downloadAndRestartWindowsUpdate(
        release: rel,
        onProgress: (p, rec, tot) {
          if (!mounted) return;
          setState(() {
            _progress = p;
            _received = rec;
            _total = tot;
          });
        },
      );
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _downloading = false;
        _error = _formatUpdaterError(e);
      });
    }
  }

  String _fmtBytes(int bytes) {
    if (bytes <= 0) return '0 B';
    if (bytes < 1000) return '$bytes B';
    if (bytes < 1000 * 1000) return '${(bytes / 1000).toStringAsFixed(1)} KB';
    if (bytes < 1000 * 1000 * 1000) {
      return '${(bytes / (1000 * 1000)).toStringAsFixed(1)} MB';
    }
    return '${(bytes / (1000 * 1000 * 1000)).toStringAsFixed(2)} GB';
  }

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final rel = _release;
    final hasUpdate =
        rel != null && isKansoVersionNewer(_currentVersion, rel.version);

    if (_checking) {
      return Padding(
        padding: const EdgeInsets.symmetric(vertical: 20),
        child: Row(
          mainAxisAlignment: MainAxisAlignment.center,
          children: <Widget>[
            SizedBox(
              width: 16,
              height: 16,
              child: CircularProgressIndicator(strokeWidth: 2, color: t.accent),
            ),
            const SizedBox(width: 10),
            Text(
              '正在检查最新版本…',
              style: KansoTypography.bodySecondary(t.textSecondary),
            ),
          ],
        ),
      );
    }

    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Row(
          children: <Widget>[
            Container(
              padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
              decoration: BoxDecoration(
                color: hasUpdate ? t.accentSoft : t.surfaceSubtle,
                borderRadius: BorderRadius.circular(8),
              ),
              child: Text(
                hasUpdate
                    ? '发现新版本 ${rel.tagName}'
                    : (rel != null ? '已是最新 (${rel.tagName})' : '当前 v$_currentVersion'),
                style: KansoTypography.codeMono(
                  hasUpdate ? t.accent : t.textSecondary,
                ).copyWith(fontSize: 11.5, fontWeight: FontWeight.w600),
              ),
            ),
            const Spacer(),
            if (_currentVersion.isNotEmpty)
              Text(
                '当前 v$_currentVersion',
                style: KansoTypography.codeMono(t.textTertiary)
                    .copyWith(fontSize: 11),
              ),
          ],
        ),
        if (_error != null) ...<Widget>[
          const SizedBox(height: 10),
          Container(
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(
              color: t.statusError.withValues(alpha: 0.10),
              borderRadius: BorderRadius.circular(10),
            ),
            child: Text(
              _error!,
              style: KansoTypography.bodySecondary(t.statusError)
                  .copyWith(fontSize: 12),
            ),
          ),
        ],
        if (rel != null) ...<Widget>[
          const SizedBox(height: 12),
          Text(
            '更新内容',
            style: KansoTypography.bodySecondary(t.textPrimary)
                .copyWith(fontSize: 12, fontWeight: FontWeight.w600),
          ),
          const SizedBox(height: 6),
          Container(
            constraints: const BoxConstraints(maxHeight: 210),
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(
              color: t.surfaceSubtle,
              borderRadius: BorderRadius.circular(10),
            ),
            child: SingleChildScrollView(
              child: SelectableText(
                rel.body,
                style: KansoTypography.bodySecondary(t.textSecondary)
                    .copyWith(fontSize: 12, height: 1.5),
              ),
            ),
          ),
        ],
        if (_downloading) ...<Widget>[
          const SizedBox(height: 12),
          ClipRRect(
            borderRadius: BorderRadius.circular(6),
            child: LinearProgressIndicator(
              value: _total > 0 ? _progress : null,
              minHeight: 6,
              backgroundColor: t.surfaceSubtle,
              color: t.accent,
            ),
          ),
          const SizedBox(height: 6),
          Text(
            _total > 0
                ? '下载中 ${_fmtBytes(_received)} / ${_fmtBytes(_total)} (${(_progress * 100).round()}%)'
                : '下载中 ${_fmtBytes(_received)}…',
            style: KansoTypography.codeMono(t.textTertiary)
                .copyWith(fontSize: 11),
          ),
        ],
        const SizedBox(height: 14),
        Row(
          children: <Widget>[
            KansoActionButton(
              label: '重新检查',
              icon: Icons.refresh_rounded,
              onPressed: _downloading ? null : _check,
            ),
            const Spacer(),
            if (rel != null && rel.downloadUrl != null && hasUpdate)
              KansoActionButton(
                label: _downloading ? '更新中…' : '下载并更新重启',
                icon: Icons.system_update_alt_rounded,
                primary: true,
                loading: _downloading,
                onPressed: _downloading ? null : _startUpdate,
              )
            else if (rel != null && rel.downloadUrl != null)
              KansoActionButton(
                label: _downloading ? '下载中…' : '重新下载并重启',
                icon: Icons.download_rounded,
                loading: _downloading,
                onPressed: _downloading ? null : _startUpdate,
              ),
          ],
        ),
      ],
    );
  }
}
