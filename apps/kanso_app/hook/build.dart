import 'dart:io';

import 'package:flutter_rust_bridge_hooks/flutter_rust_bridge_hooks.dart';

Future<void> main(List<String> args) async {
  await build(args, (input, output) async {
    final env = <String, String>{};
    if (Platform.isWindows) {
      // Keep Cargo scratch files on D: when available to avoid filling C:.
      final driveTmp = Directory(r'D:\Git\Kanso\target\tmp');
      if (driveTmp.existsSync()) {
        env['TEMP'] = driveTmp.path;
        env['TMP'] = driveTmp.path;
      }
    }
    await FlutterRustBridgeNativeAssetsBuilder(
      assetName: 'src/rust/frb_generated.io.dart',
      cratePath: '../../crates/xo-ctl',
      features: const <String>['frb'],
      buildMode: FlutterRustBridgeBuildMode.debug,
      extraCargoEnvironmentVariables: env,
    ).run(
      input: input,
      output: output,
    );
  });
}
