import 'dart:io' show Platform;

import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';
import 'package:window_manager/window_manager.dart';

import 'app/kanso_app.dart';
import 'app/kanso_window_bounds.dart';
import 'state/kanso_frb_bridge.dart';
import 'state/kanso_local_store.dart';
import 'state/kanso_providers.dart';

Future<void> main(List<String> args) async {
  WidgetsFlutterBinding.ensureInitialized();
  final autoEnableTun = args.any((a) => a.trim() == '--enable-tun');

  // Hide native OS title bar on Windows so the app uses its seamless custom chrome.
  if (!kIsWeb && Platform.isWindows) {
    try {
      final window = WindowManager.instance.getCurrent();
      if (window != null) {
        window.title = 'Kanso';
        window.titleBarStyle = TitleBarStyle.hidden;
        window.isWindowControlButtonsVisible = false;
      }
    } catch (_) {
      // Ignore if running in a headless/unsupported host.
    }
  }

  // Initialize FRB/RustLib BEFORE opening local store so Windows DPAPI
  // envelopes (`XODPAPI1:`) decrypt cleanly on every startup.
  final frbBridge = await KansoFrbCoreBridge.tryInit();
  final localStore = await KansoFileLocalStore.open();
  await KansoWindowBoundsStore.restore();
  runApp(
    ProviderScope(
      overrides: [
        kansoLocalStoreProvider.overrideWithValue(localStore),
        kansoAutoEnableTunProvider.overrideWithValue(autoEnableTun),
        if (frbBridge != null)
          kansoBridgeProvider.overrideWithValue(frbBridge),
      ],
      child: const KansoRootApp(),
    ),
  );
}
