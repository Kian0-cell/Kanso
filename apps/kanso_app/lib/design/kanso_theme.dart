import 'package:material_ui/material_ui.dart';

import 'kanso_colors.dart';

/// Builds Flutter 3.50 `material_ui` [ThemeData] carrying [KansoThemeTokens].
class KansoTheme {
  KansoTheme._();

  static ThemeData light({
    KansoAccentPreset accentPreset = KansoAccentPreset.cobalt,
    bool highContrast = false,
  }) {
    final tokens = KansoThemeTokens.light(
      accentPreset: accentPreset,
      highContrast: highContrast,
    );
    return _build(tokens);
  }

  static ThemeData dark({
    KansoAccentPreset accentPreset = KansoAccentPreset.cobalt,
    bool highContrast = false,
  }) {
    final tokens = KansoThemeTokens.dark(
      accentPreset: accentPreset,
      highContrast: highContrast,
    );
    return _build(tokens);
  }

  static ThemeData _build(KansoThemeTokens tokens) {
    final scheme = ColorScheme(
      brightness: tokens.brightness,
      primary: tokens.accent,
      onPrimary: tokens.onAccent,
      secondary: tokens.statusGood,
      onSecondary: KansoColors.onAccentLight,
      error: tokens.statusError,
      onError: KansoColors.onAccentLight,
      surface: tokens.surface,
      onSurface: tokens.textPrimary,
      surfaceContainerLowest: tokens.canvas,
      surfaceContainerLow: tokens.surface,
      surfaceContainer: tokens.surfaceElevated,
      surfaceContainerHigh: tokens.surfaceSubtle,
      surfaceContainerHighest: tokens.surfaceSubtle,
      outline: tokens.borderHairline,
      outlineVariant: tokens.borderHairline,
    );

    return ThemeData(
      useMaterial3: true,
      brightness: tokens.brightness,
      colorScheme: scheme,
      scaffoldBackgroundColor: tokens.canvas,
      dividerColor: tokens.borderHairline,
      splashFactory: NoSplash.splashFactory,
      highlightColor: tokens.accentSoft,
      extensions: <ThemeExtension<dynamic>>[tokens],
      tooltipTheme: TooltipThemeData(
        decoration: BoxDecoration(
          color: tokens.surfaceElevated,
          borderRadius: BorderRadius.circular(8),
          border: Border.all(color: tokens.borderHairline),
        ),
        textStyle: TextStyle(color: tokens.textPrimary, fontSize: 12),
      ),
    );
  }
}
