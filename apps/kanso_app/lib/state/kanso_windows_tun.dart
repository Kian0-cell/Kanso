import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart' show kIsWeb;

/// Windows UAC elevation + `xo-helper.exe` Wintun L3 lifecycle manager.
///
/// When the user turns on TUN (`虚拟网卡`) from a non-elevated Kanso session,
/// [relaunchElevatedForTun] triggers the native Windows UAC Administrator prompt
/// and restarts Kanso with `--enable-tun`. Inside an elevated session,
/// [startHelperTun] launches `xo-helper.exe --console --tun-autostart` hidden
/// with real Wintun routing, and [stopHelperTun] triggers graceful route/DNS
/// rollback via `xo-tun-stop.signal`.
class KansoWindowsTunManager {
  KansoWindowsTunManager._();

  static Process? _helperProcess;
  static String? _activeSharedDir;

  /// Returns `true` when the current Windows process holds Administrator rights.
  static Future<bool> isRunningAsAdmin() async {
    if (kIsWeb || !Platform.isWindows) return false;
    try {
      final res = await Process.run(
        'net',
        const <String>['session'],
        runInShell: false,
      ).timeout(const Duration(seconds: 3));
      return res.exitCode == 0;
    } catch (_) {
      return false;
    }
  }

  /// Trigger a native Windows UAC prompt to relaunch `kanso_app.exe --enable-tun`
  /// as Administrator. Returns `true` if UAC was approved and the elevated process
  /// was spawned; returns `false` if the user cancelled UAC or launch failed.
  static Future<bool> relaunchElevatedForTun() async {
    if (kIsWeb || !Platform.isWindows) return false;
    final exePath = Platform.resolvedExecutable;
    if (exePath.isEmpty || !File(exePath).existsSync()) return false;

    final escapedExe = exePath.replaceAll("'", "''");
    final workDir = File(exePath).parent.path.replaceAll("'", "''");
    final psScript =
        "Start-Process -FilePath '$escapedExe' -ArgumentList '--enable-tun' -WorkingDirectory '$workDir' -Verb RunAs";

    try {
      final res = await Process.run(
        'powershell.exe',
        <String>[
          '-NoProfile',
          '-NonInteractive',
          '-WindowStyle',
          'Hidden',
          '-Command',
          psScript,
        ],
        runInShell: false,
      );
      return res.exitCode == 0;
    } catch (_) {
      return false;
    }
  }

  static String? _findHelperExe() {
    final exeDir = File(Platform.resolvedExecutable).parent.path;
    final candidates = <String>[
      '$exeDir${Platform.pathSeparator}xo-helper.exe',
      '${Directory.current.path}${Platform.pathSeparator}xo-helper.exe',
      'D:${Platform.pathSeparator}Git${Platform.pathSeparator}Kanso${Platform.pathSeparator}target${Platform.pathSeparator}release${Platform.pathSeparator}xo-helper.exe',
      'D:${Platform.pathSeparator}Git${Platform.pathSeparator}Kanso${Platform.pathSeparator}target${Platform.pathSeparator}debug${Platform.pathSeparator}xo-helper.exe',
    ];
    for (final path in candidates) {
      if (File(path).existsSync()) return path;
    }
    return null;
  }

  static String? _findWintunDll(String helperExePath) {
    final helperDir = File(helperExePath).parent.path;
    final exeDir = File(Platform.resolvedExecutable).parent.path;
    final candidates = <String>[
      '$helperDir${Platform.pathSeparator}wintun.dll',
      '$exeDir${Platform.pathSeparator}wintun.dll',
    ];
    for (final path in candidates) {
      if (File(path).existsSync()) return path;
    }
    return null;
  }

  /// Launch elevated `xo-helper.exe` with `--tun-autostart` so Wintun captures
  /// all Windows IPv4/DNS traffic (Global / Rule / Direct).
  static Future<({bool ok, String? error})> startHelperTun({
    required String sharedDir,
    required String mode,
  }) async {
    if (kIsWeb || !Platform.isWindows) {
      return (ok: false, error: '当前平台不支持 Windows Wintun 虚拟网卡');
    }
    await stopHelperTun(sharedDir: sharedDir);

    final helperExe = _findHelperExe();
    if (helperExe == null) {
      return (
        ok: false,
        error: '未找到 xo-helper.exe，请确保安装目录完整（需包含 xo-helper.exe 与 wintun.dll）',
      );
    }
    final wintunDll = _findWintunDll(helperExe);
    if (wintunDll == null) {
      return (
        ok: false,
        error: '未找到官方签名版 wintun.dll（需放置在安装目录与 xo-helper.exe 同级）',
      );
    }

    final sharedDirectory = Directory(sharedDir);
    if (!await sharedDirectory.exists()) {
      await sharedDirectory.create(recursive: true);
    }
    final helperDataDir =
        '${sharedDirectory.parent.path}${Platform.pathSeparator}helper_data';
    await Directory(helperDataDir).create(recursive: true);

    final stopSignal =
        File('$sharedDir${Platform.pathSeparator}xo-tun-stop.signal');
    if (await stopSignal.exists()) {
      try {
        await stopSignal.delete();
      } catch (_) {}
    }

    final stderrLines = <String>[];
    try {
      final proc = await Process.start(
        helperExe,
        <String>[
          '--console',
          '--tun-autostart',
          '--mode',
          mode,
          '--shared-dir',
          sharedDir,
          '--helper-dir',
          helperDataDir,
          '--wintun-dll',
          wintunDll,
        ],
        workingDirectory: File(helperExe).parent.path,
        runInShell: false,
      );
      _helperProcess = proc;
      _activeSharedDir = sharedDir;

      proc.stderr
          .transform(utf8.decoder)
          .transform(const LineSplitter())
          .listen((line) {
        if (stderrLines.length < 16) {
          stderrLines.add(line);
        }
      });
      proc.stdout.drain<void>();

      // Give Wintun adapter + route configuration a brief moment and verify
      // xo-helper did not exit immediately with an error.
      int? earlyExit;
      try {
        earlyExit = await proc.exitCode.timeout(
          const Duration(milliseconds: 550),
        );
      } on TimeoutException {
        earlyExit = null;
      }

      if (earlyExit != null) {
        _helperProcess = null;
        final detail = stderrLines.isNotEmpty
            ? stderrLines.last.trim()
            : '退出码 $earlyExit';
        return (ok: false, error: '虚拟网卡启动失败：$detail');
      }

      return (ok: true, error: null);
    } catch (e) {
      _helperProcess = null;
      return (ok: false, error: '无法启动 xo-helper.exe：$e');
    }
  }

  /// Gracefully stop `xo-helper.exe` via `xo-tun-stop.signal` so Wintun routes,
  /// DNS, NRPT, and SMHNR roll back cleanly.
  static Future<void> stopHelperTun({String? sharedDir}) async {
    final targetDir = sharedDir ?? _activeSharedDir;
    final proc = _helperProcess;
    _helperProcess = null;

    if (targetDir != null && targetDir.isNotEmpty) {
      try {
        final sig =
            File('$targetDir${Platform.pathSeparator}xo-tun-stop.signal');
        await sig.writeAsString('stop', flush: true);
      } catch (_) {}
    }

    if (proc != null) {
      try {
        await proc.exitCode.timeout(const Duration(seconds: 3));
      } catch (_) {
        try {
          proc.kill();
        } catch (_) {}
      }
    }
  }

  /// Whether a Kanso-managed `xo-helper.exe` process is currently active.
  static bool get isHelperRunning => _helperProcess != null;
}
