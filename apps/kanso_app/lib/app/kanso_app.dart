import 'dart:io' show Platform;

import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:liquid_glass_widgets/liquid_glass_widgets.dart';
import 'package:material_ui/material_ui.dart';
import 'package:window_manager/window_manager.dart';

import '../adapters/kanso_ui_compat_bridge.dart';
import '../design/kanso_design.dart';
import '../l10n/generated/kanso_localizations.dart';
import '../state/kanso_providers.dart';
import '../tray/kanso_tray_controller.dart';
import 'kanso_platform_bridge.dart';
import 'kanso_shell.dart';

/// Root Kanso application widget using standalone Flutter 3.50 `material_ui`
/// (`GlobalMaterialLocalizations.delegates` covers Material + Cupertino + Widgets).
class KansoRootApp extends ConsumerStatefulWidget {
  const KansoRootApp({
    super.key,
    this.initialTrayMode = false,
  });

  final bool initialTrayMode;

  @override
  ConsumerState<KansoRootApp> createState() => _KansoRootAppState();
}

class _KansoRootAppState extends ConsumerState<KansoRootApp> {
  bool _reduceTransparency = false;
  late bool _trayMode;
  KansoSavedWindowBounds? _savedBounds;

  void _enterTrayMode() {
    if (!kIsWeb && Platform.isWindows) {
      try {
        final w = WindowManager.instance.getCurrent();
        if (w != null) {
          final wasMax = w.isMaximized;
          final b = w.bounds;
          _savedBounds = KansoSavedWindowBounds(
            bounds: Rect.fromLTWH(b.x, b.y, b.width, b.height),
            isMaximized: wasMax,
          );
          if (wasMax) {
            w.unmaximize();
          }
          const miniW = 360.0;
          const miniH = 446.0;
          final nextX = (b.x + b.width - miniW - 16).clamp(16.0, 7200.0);
          final nextY = (b.y + 40).clamp(16.0, 4000.0);
          w.bounds = Rect.fromLTWH(nextX, nextY, miniW, miniH).toNative();
          w.isAlwaysOnTop = true;
        }
      } catch (_) {}
    }
    setState(() => _trayMode = true);
  }

  void _exitTrayMode() {
    if (!kIsWeb && Platform.isWindows) {
      try {
        final w = WindowManager.instance.getCurrent();
        if (w != null) {
          w.isAlwaysOnTop = false;
          final saved = _savedBounds;
          if (saved != null) {
            w.bounds = saved.bounds.toNative();
            if (saved.isMaximized) {
              w.maximize();
            }
          }
        }
      } catch (_) {}
    }
    setState(() => _trayMode = false);
  }

  Future<void> _quitApp() async {
    try {
      await ref.read(kansoAppProvider.notifier).stopProxyAndRestore();
    } catch (_) {}
    if (!kIsWeb && Platform.isWindows) {
      try {
        WindowManager.instance.getCurrent()?.close();
      } catch (_) {}
    }
  }

  @override
  void initState() {
    super.initState();
    _trayMode = widget.initialTrayMode;
    _initPlatform();
  }

  Future<void> _initPlatform() async {
    final rt = await KansoPlatformBridge.queryReduceTransparency();
    if (mounted && rt != _reduceTransparency) {
      setState(() => _reduceTransparency = rt);
    }
  }

  @override
  Widget build(BuildContext context) {
    final (themeMode, accentPreset, glassMode, localeCode, onboardingCompleted) =
        ref.watch(
      kansoAppProvider.select(
        (s) => (
          s.settings.themeMode,
          s.settings.accentPreset,
          s.settings.glassMode,
          s.settings.localeCode,
          s.onboardingCompleted,
        ),
      ),
    );
    final platformBrightness = MediaQuery.platformBrightnessOf(context);
    final effectiveBrightness = switch (themeMode) {
      ThemeMode.light => Brightness.light,
      ThemeMode.dark => Brightness.dark,
      ThemeMode.system => platformBrightness,
    };
    final highContrast = MediaQuery.highContrastOf(context);
    final lightTheme = KansoTheme.light(
      accentPreset: accentPreset,
      highContrast: highContrast,
    );
    final darkTheme = KansoTheme.dark(
      accentPreset: accentPreset,
      highContrast: highContrast,
    );
    final activeTokens = effectiveBrightness == Brightness.dark
        ? KansoThemeTokens.dark(
            accentPreset: accentPreset,
            highContrast: highContrast,
          )
        : KansoThemeTokens.light(
            accentPreset: accentPreset,
            highContrast: highContrast,
          );

    return wrapKansoLiquidGlass(
      brightness: effectiveBrightness,
      accentColor: activeTokens.accent,
      canvasColor: activeTokens.canvas,
      surfaceColor: activeTokens.surface,
      respectSystemAccessibility: true,
      initialQuality: GlassQuality.standard,
      reduceTransparency: _reduceTransparency ||
          glassMode == KansoGlassMaterialMode.solid,
      child: MaterialApp(
        title: 'Kanso',
        debugShowCheckedModeBanner: false,
        theme: lightTheme,
        darkTheme: darkTheme,
        themeMode: themeMode,
        locale: Locale(localeCode),
        supportedLocales: KansoLocalizations.supportedLocales,
        localizationsDelegates: const <LocalizationsDelegate<dynamic>>[
          KansoLocalizations.delegate,
          ...GlobalMaterialLocalizations.delegates,
        ],
        home: _trayMode
            ? KansoTrayPopoverView(
                onExpandMainWindow: _exitTrayMode,
                onQuit: _quitApp,
              )
            : (!onboardingCompleted
                ? KansoOnboardingFlow(
                    onComplete: () =>
                        ref.read(kansoAppProvider.notifier).completeOnboarding(),
                  )
                : KansoShell(
                    reduceTransparency: _reduceTransparency,
                    onRequestTrayMode: _enterTrayMode,
                  )),
      ),
    );
  }
}
