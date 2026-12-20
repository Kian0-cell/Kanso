import 'package:material_ui/material_ui.dart';

import 'kanso_colors.dart';
import 'kanso_spacing.dart';
import 'kanso_typography.dart';

/// Builds Flutter 3.50 `material_ui` [ThemeData] carrying [KansoThemeTokens]
/// and precision desktop component styling (zero bloated default M3 chrome).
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

    final controlBorder = OutlineInputBorder(
      borderRadius: BorderRadius.circular(KansoRadii.control),
      borderSide: BorderSide(color: tokens.borderHairline, width: 1),
    );
    final focusedBorder = OutlineInputBorder(
      borderRadius: BorderRadius.circular(KansoRadii.control),
      borderSide: BorderSide(color: tokens.accent, width: 1.2),
    );

    return ThemeData(
      useMaterial3: true,
      brightness: tokens.brightness,
      colorScheme: scheme,
      scaffoldBackgroundColor: tokens.canvas,
      dividerColor: tokens.borderHairline,
      splashFactory: NoSplash.splashFactory,
      highlightColor: tokens.accentSoft,
      hoverColor: tokens.surfaceSubtle.withValues(alpha: 0.6),
      extensions: <ThemeExtension<dynamic>>[tokens],
      filledButtonTheme: FilledButtonThemeData(
        style: FilledButton.styleFrom(
          elevation: 0,
          backgroundColor: tokens.accent,
          foregroundColor: tokens.onAccent,
          minimumSize: const Size(0, 34),
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
          textStyle: KansoTypography.bodySecondary(tokens.onAccent).copyWith(
            fontSize: 12.5,
            fontWeight: FontWeight.w600,
          ),
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(KansoRadii.control),
          ),
        ),
      ),
      outlinedButtonTheme: OutlinedButtonThemeData(
        style: OutlinedButton.styleFrom(
          elevation: 0,
          foregroundColor: tokens.textPrimary,
          backgroundColor: tokens.surface,
          minimumSize: const Size(0, 34),
          padding: const EdgeInsets.symmetric(horizontal: 13, vertical: 8),
          side: BorderSide(color: tokens.borderHairline, width: 1),
          textStyle: KansoTypography.bodySecondary(tokens.textPrimary).copyWith(
            fontSize: 12.5,
            fontWeight: FontWeight.w500,
          ),
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(KansoRadii.control),
          ),
        ),
      ),
      textButtonTheme: TextButtonThemeData(
        style: TextButton.styleFrom(
          foregroundColor: tokens.accent,
          minimumSize: const Size(0, 32),
          padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
          textStyle: KansoTypography.bodySecondary(tokens.accent).copyWith(
            fontSize: 12.5,
            fontWeight: FontWeight.w600,
          ),
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(KansoRadii.control),
          ),
        ),
      ),
      inputDecorationTheme: InputDecorationTheme(
        isDense: true,
        filled: true,
        fillColor: tokens.surfaceSubtle.withValues(alpha: 0.65),
        contentPadding: const EdgeInsets.symmetric(
          horizontal: 12,
          vertical: 10,
        ),
        hintStyle: KansoTypography.bodySecondary(tokens.textTertiary).copyWith(
          fontSize: 12.5,
        ),
        labelStyle: KansoTypography.bodySecondary(tokens.textSecondary)
            .copyWith(fontSize: 12.5),
        border: controlBorder,
        enabledBorder: controlBorder,
        focusedBorder: focusedBorder,
      ),
      switchTheme: SwitchThemeData(
        materialTapTargetSize: MaterialTapTargetSize.shrinkWrap,
        thumbColor: WidgetStateProperty.resolveWith((states) {
          if (states.contains(WidgetState.selected)) {
            return tokens.onAccent;
          }
          return tokens.textSecondary;
        }),
        trackColor: WidgetStateProperty.resolveWith((states) {
          if (states.contains(WidgetState.selected)) {
            return tokens.accent;
          }
          return tokens.surfaceSubtle;
        }),
        trackOutlineColor: WidgetStateProperty.resolveWith((states) {
          if (states.contains(WidgetState.selected)) {
            return KansoColors.transparent;
          }
          return tokens.borderHairline;
        }),
      ),
      chipTheme: ChipThemeData(
        backgroundColor: tokens.surface,
        selectedColor: tokens.accentSoft,
        side: BorderSide(color: tokens.borderHairline, width: 1),
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(KansoRadii.control),
        ),
        labelStyle: KansoTypography.bodySecondary(tokens.textSecondary)
            .copyWith(fontSize: 12, fontWeight: FontWeight.w500),
        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
      ),
      scrollbarTheme: ScrollbarThemeData(
        thickness: WidgetStateProperty.all(5),
        radius: const Radius.circular(KansoRadii.pill),
        thumbColor: WidgetStateProperty.all(
          tokens.textTertiary.withValues(alpha: 0.35),
        ),
      ),
      tooltipTheme: TooltipThemeData(
        waitDuration: const Duration(milliseconds: 350),
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
        decoration: BoxDecoration(
          color: tokens.surfaceElevated,
          borderRadius: BorderRadius.circular(KansoRadii.control),
          border: Border.all(color: tokens.borderHairline),
          boxShadow: <BoxShadow>[
            BoxShadow(
              color: KansoColors.clearGlassScrim.withValues(alpha: 0.24),
              blurRadius: 12,
              offset: const Offset(0, 4),
            ),
          ],
        ),
        textStyle: KansoTypography.bodySecondary(tokens.textPrimary)
            .copyWith(fontSize: 11.5),
      ),
    );
  }
}
