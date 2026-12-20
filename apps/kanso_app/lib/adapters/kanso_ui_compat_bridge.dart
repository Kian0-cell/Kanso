// ignore_for_file: deprecated_member_use
// Isolated compatibility bridge for third-party packages (e.g. liquid_glass_widgets 1.31.0)
// that have not yet migrated from package:flutter/{material,cupertino}.dart to
// Flutter 3.50's standalone material_ui / cupertino_ui packages.
// Do NOT import deprecated libraries outside lib/adapters/.

import 'package:flutter/cupertino.dart' as legacy_cupertino;
import 'package:flutter/material.dart' as legacy_material;
import 'package:flutter/widgets.dart';
import 'package:liquid_glass_widgets/liquid_glass_widgets.dart';

/// Resolves brightness for `liquid_glass_widgets` without forcing the package
/// to import `material_ui` or legacy `flutter/material.dart`.
Brightness? kansoLegacyBrightnessResolver(BuildContext context) {
  final legacyCupertino =
      legacy_cupertino.CupertinoTheme.maybeBrightnessOf(context);
  if (legacyCupertino != null) {
    return legacyCupertino;
  }
  return context.findAncestorWidgetOfExactType<legacy_material.Theme>()?.data.brightness;
}

/// Bridges Kanso's resolved [Brightness] and primary accent down to legacy
/// `CupertinoTheme` / `Theme` ancestors expected by `liquid_glass_widgets 1.31.0`.
class KansoCupertinoUiCompatibilityBridge extends StatelessWidget {
  const KansoCupertinoUiCompatibilityBridge({
    super.key,
    required this.brightness,
    required this.accentColor,
    required this.child,
  });

  final Brightness brightness;
  final Color accentColor;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    return legacy_cupertino.CupertinoTheme(
      data: legacy_cupertino.CupertinoThemeData(
        brightness: brightness,
        primaryColor: accentColor,
      ),
      child: child,
    );
  }
}

/// Bridges Kanso's resolved [Brightness] and color scheme to legacy `Theme`
/// ancestors for plugins that query `Theme.of(context)`.
class KansoMaterialUiCompatibilityBridge extends StatelessWidget {
  const KansoMaterialUiCompatibilityBridge({
    super.key,
    required this.brightness,
    required this.accentColor,
    required this.canvasColor,
    required this.surfaceColor,
    required this.child,
  });

  final Brightness brightness;
  final Color accentColor;
  final Color canvasColor;
  final Color surfaceColor;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    final scheme = legacy_material.ColorScheme.fromSeed(
      seedColor: accentColor,
      brightness: brightness,
      surface: surfaceColor,
    );
    return legacy_material.Theme(
      data: legacy_material.ThemeData(
        useMaterial3: true,
        brightness: brightness,
        colorScheme: scheme,
        scaffoldBackgroundColor: canvasColor,
      ),
      child: child,
    );
  }
}

/// Root wrapper configuring `LiquidGlassWidgets.wrap` with Kanso's brightness
/// resolver and adaptive quality rules.
Widget wrapKansoLiquidGlass({
  required Widget child,
  required Brightness brightness,
  required Color accentColor,
  required Color canvasColor,
  required Color surfaceColor,
  required bool respectSystemAccessibility,
  required GlassQuality initialQuality,
  required bool reduceTransparency,
}) {
  return KansoMaterialUiCompatibilityBridge(
    brightness: brightness,
    accentColor: accentColor,
    canvasColor: canvasColor,
    surfaceColor: surfaceColor,
    child: KansoCupertinoUiCompatibilityBridge(
      brightness: brightness,
      accentColor: accentColor,
      child: LiquidGlassWidgets.wrap(
        brightnessResolver: kansoLegacyBrightnessResolver,
        respectSystemAccessibility: respectSystemAccessibility,
        adaptiveQuality: false,
        theme: GlassThemeData(
          light: GlassThemeVariant(
            settings: GlassThemeSettings(
              blur: reduceTransparency ? 0 : 12,
              glassColor: const Color(0xCCFFFFFF),
            ),
          ),
          dark: GlassThemeVariant(
            settings: GlassThemeSettings(
              blur: reduceTransparency ? 0 : 16,
              glassColor: const Color(0xB816181C),
            ),
          ),
        ),
        child: GlassAccessibilityScope(
          reduceTransparency: reduceTransparency,
          child: child,
        ),
      ),
    ),
  );
}
