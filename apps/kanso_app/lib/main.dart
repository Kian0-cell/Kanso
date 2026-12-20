import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import 'app/kanso_app.dart';
import 'state/kanso_frb_bridge.dart';
import 'state/kanso_providers.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  final frbBridge = await KansoFrbCoreBridge.tryInit();
  runApp(
    ProviderScope(
      overrides: [
        if (frbBridge != null)
          kansoBridgeProvider.overrideWithValue(frbBridge),
      ],
      child: const KansoRootApp(),
    ),
  );
}
