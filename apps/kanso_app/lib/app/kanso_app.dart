import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:liquid_glass_widgets/liquid_glass_widgets.dart';
import 'package:material_ui/material_ui.dart';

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
    final state = ref.watch(kansoAppProvider);
    final settings = state.settings;
    final platformBrightness = MediaQuery.platformBrightnessOf(context);
    final effectiveBrightness = switch (settings.themeMode) {
      ThemeMode.light => Brightness.light,
      ThemeMode.dark => Brightness.dark,
      ThemeMode.system => platformBrightness,
    };
    final highContrast = MediaQuery.highContrastOf(context);
    final lightTheme = KansoTheme.light(
      accentPreset: settings.accentPreset,
      highContrast: highContrast,
    );
    final darkTheme = KansoTheme.dark(
      accentPreset: settings.accentPreset,
      highContrast: highContrast,
    );
    final activeTokens = effectiveBrightness == Brightness.dark
        ? KansoThemeTokens.dark(
            accentPreset: settings.accentPreset,
            highContrast: highContrast,
          )
        : KansoThemeTokens.light(
            accentPreset: settings.accentPreset,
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
          settings.glassMode == KansoGlassMaterialMode.solid,
      child: MaterialApp(
        title: 'Kanso',
        debugShowCheckedModeBanner: false,
        theme: lightTheme,
        darkTheme: darkTheme,
        themeMode: settings.themeMode,
        locale: Locale(settings.localeCode),
        supportedLocales: KansoLocalizations.supportedLocales,
        localizationsDelegates: const <LocalizationsDelegate<dynamic>>[
          KansoLocalizations.delegate,
          ...GlobalMaterialLocalizations.delegates,
        ],
        home: _trayMode
            ? KansoTrayPopoverView(
                onExpandMainWindow: () => setState(() => _trayMode = false),
                onQuit: () {},
              )
            : (!state.onboardingCompleted
                ? KansoOnboardingFlow(
                    onComplete: () =>
                        ref.read(kansoAppProvider.notifier).completeOnboarding(),
                  )
                : KansoShell(
                    reduceTransparency: _reduceTransparency,
                    onRequestTrayMode: () => setState(() => _trayMode = true),
                  )),
      ),
    );
  }
}
