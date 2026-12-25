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
    } else if (Platform.isMacOS) {
      // Forward LIBCLANG_PATH so rquickjs-sys bindgen finds Xcode's libclang,
      // and pin IPHONEOS_DEPLOYMENT_TARGET >= 17.0 so rustc links against iOS
      // libSystem providing `___chkstk_darwin` for aws-lc-sys & blake3 C objects.
      final libclang = Platform.environment['LIBCLANG_PATH'];
      if (libclang != null && libclang.isNotEmpty) {
        env['LIBCLANG_PATH'] = libclang;
      }
      env['IPHONEOS_DEPLOYMENT_TARGET'] =
          Platform.environment['IPHONEOS_DEPLOYMENT_TARGET'] ?? '17.0';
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
