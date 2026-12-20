import 'package:material_ui/material_ui.dart';

/// Accent color presets configurable in Settings → Appearance.
enum KansoAccentPreset {
  cobalt,
  graphite,
  slateTeal,
}

/// Color token palette adhering to the 90 / 8 / 2 proportion.
///
/// No file under `lib/features/` may hardcode raw `Color(0xFF...)` values;
/// all colors must be sourced from [KansoThemeTokens] via `context.kanso`.
class KansoColors {
  KansoColors._();

  // Warm Daylight (Editorial Paper — crisp monochrome planes)
  static const Color lightCanvas = Color(0xFFF6F7F9);
  static const Color lightSurface = Color(0xFFFFFFFF);
  static const Color lightSurfaceElevated = Color(0xFFFFFFFF);
  static const Color lightSurfaceSubtle = Color(0xFFEEEFF2);
  static const Color lightBorderHairline = Color(0x1409090B);
  static const Color lightGlassRim = Color(0x1F09090B);
  static const Color lightTextPrimary = Color(0xFF09090B);
  static const Color lightTextSecondary = Color(0xFF52525B);
  static const Color lightTextTertiary = Color(0xFF71717A);
  static const Color lightAccentCobalt = Color(0xFF2563EB);
  static const Color lightAccentSoftCobalt = Color(0x1A2563EB);
  static const Color lightAccentGraphite = Color(0xFF333842);
  static const Color lightAccentSoftGraphite = Color(0x1A333842);
  static const Color lightAccentSlateTeal = Color(0xFF0E7490);
  static const Color lightAccentSoftSlateTeal = Color(0x1A0E7490);
  static const Color lightStatusGood = Color(0xFF1E9E68);
  static const Color lightStatusWarn = Color(0xFFC88719);
  static const Color lightStatusError = Color(0xFFD14B4B);
  static const Color lightChartUpload = Color(0xFF64748B);
  static const Color lightChartDownload = Color(0xFF2563EB);

  // Obsidian Dark (Architectural Zinc-Carbon — zero muddy blue-black)
  static const Color darkCanvas = Color(0xFF09090B);
  static const Color darkSurface = Color(0xFF111113);
  static const Color darkSurfaceElevated = Color(0xFF18181B);
  static const Color darkSurfaceSubtle = Color(0xFF1F1F23);
  static const Color darkBorderHairline = Color(0x18FFFFFF);
  static const Color darkGlassRim = Color(0x22FFFFFF);
  static const Color darkTextPrimary = Color(0xFFFAFAFA);
  static const Color darkTextSecondary = Color(0xFFA1A1AA);
  static const Color darkTextTertiary = Color(0xFF71717A);
  static const Color darkAccentCobalt = Color(0xFF5B96FF);
  static const Color darkAccentSoftCobalt = Color(0x265B96FF);
  static const Color darkAccentGraphite = Color(0xFFC2C8D4);
  static const Color darkAccentSoftGraphite = Color(0x26C2C8D4);
  static const Color darkAccentSlateTeal = Color(0xFF45B7C9);
  static const Color darkAccentSoftSlateTeal = Color(0x2645B7C9);
  static const Color darkStatusGood = Color(0xFF3FD091);
  static const Color darkStatusWarn = Color(0xFFEDAF4C);
  static const Color darkStatusError = Color(0xFFEF6B6B);
  static const Color darkChartUpload = Color(0xFF8B98B0);
  static const Color darkChartDownload = Color(0xFF5B96FF);

  // Clear-glass scrim overlay for complex content (35% dark).
  static const Color clearGlassScrim = Color(0x59000000);
  static const Color transparent = Color(0x00000000);
  static const Color onAccentLight = Color(0xFFFFFFFF);
}

/// Complete theme extension carrying Kanso semantic colors and contrast adjustments.
@immutable
class KansoThemeTokens extends ThemeExtension<KansoThemeTokens> {
  const KansoThemeTokens({
    required this.brightness,
    required this.canvas,
    required this.surface,
    required this.surfaceElevated,
    required this.surfaceSubtle,
    required this.borderHairline,
    required this.glassRim,
    required this.textPrimary,
    required this.textSecondary,
    required this.textTertiary,
    required this.accent,
    required this.accentSoft,
    required this.statusGood,
    required this.statusWarn,
    required this.statusError,
    required this.chartUpload,
    required this.chartDownload,
    required this.highContrast,
  });

  final Brightness brightness;
  final Color canvas;
  final Color surface;
  final Color surfaceElevated;
  final Color surfaceSubtle;
  final Color borderHairline;
  final Color glassRim;
  final Color textPrimary;
  final Color textSecondary;
  final Color textTertiary;
  final Color accent;
  final Color accentSoft;
  final Color statusGood;
  final Color statusWarn;
  final Color statusError;
  final Color chartUpload;
  final Color chartDownload;
  final bool highContrast;

  bool get isDark => brightness == Brightness.dark;

  Color get onAccent => isDark && accent == KansoColors.darkAccentGraphite
      ? KansoColors.darkCanvas
      : KansoColors.onAccentLight;

  static KansoThemeTokens light({
    KansoAccentPreset accentPreset = KansoAccentPreset.cobalt,
    bool highContrast = false,
  }) {
    final (accent, accentSoft) = switch (accentPreset) {
      KansoAccentPreset.cobalt => (
          KansoColors.lightAccentCobalt,
          KansoColors.lightAccentSoftCobalt,
        ),
      KansoAccentPreset.graphite => (
          KansoColors.lightAccentGraphite,
          KansoColors.lightAccentSoftGraphite,
        ),
      KansoAccentPreset.slateTeal => (
          KansoColors.lightAccentSlateTeal,
          KansoColors.lightAccentSoftSlateTeal,
        ),
    };
    return KansoThemeTokens(
      brightness: Brightness.light,
      canvas: KansoColors.lightCanvas,
      surface: KansoColors.lightSurface,
      surfaceElevated: KansoColors.lightSurfaceElevated,
      surfaceSubtle: KansoColors.lightSurfaceSubtle,
      borderHairline: highContrast
          ? KansoColors.lightTextPrimary.withValues(alpha: 0.24)
          : KansoColors.lightBorderHairline,
      glassRim: KansoColors.lightGlassRim,
      textPrimary: KansoColors.lightTextPrimary,
      textSecondary: highContrast
          ? KansoColors.lightTextPrimary.withValues(alpha: 0.85)
          : KansoColors.lightTextSecondary,
      textTertiary: highContrast
          ? KansoColors.lightTextSecondary
          : KansoColors.lightTextTertiary,
      accent: accent,
      accentSoft: accentSoft,
      statusGood: KansoColors.lightStatusGood,
      statusWarn: KansoColors.lightStatusWarn,
      statusError: KansoColors.lightStatusError,
      chartUpload: KansoColors.lightChartUpload,
      chartDownload: accentPreset == KansoAccentPreset.cobalt
          ? KansoColors.lightChartDownload
          : accent,
      highContrast: highContrast,
    );
  }

  static KansoThemeTokens dark({
    KansoAccentPreset accentPreset = KansoAccentPreset.cobalt,
    bool highContrast = false,
  }) {
    final (accent, accentSoft) = switch (accentPreset) {
      KansoAccentPreset.cobalt => (
          KansoColors.darkAccentCobalt,
          KansoColors.darkAccentSoftCobalt,
        ),
      KansoAccentPreset.graphite => (
          KansoColors.darkAccentGraphite,
          KansoColors.darkAccentSoftGraphite,
        ),
      KansoAccentPreset.slateTeal => (
          KansoColors.darkAccentSlateTeal,
          KansoColors.darkAccentSoftSlateTeal,
        ),
    };
    return KansoThemeTokens(
      brightness: Brightness.dark,
      canvas: KansoColors.darkCanvas,
      surface: KansoColors.darkSurface,
      surfaceElevated: KansoColors.darkSurfaceElevated,
      surfaceSubtle: KansoColors.darkSurfaceSubtle,
      borderHairline: highContrast
          ? KansoColors.darkTextPrimary.withValues(alpha: 0.28)
          : KansoColors.darkBorderHairline,
      glassRim: KansoColors.darkGlassRim,
      textPrimary: KansoColors.darkTextPrimary,
      textSecondary: highContrast
          ? KansoColors.darkTextPrimary.withValues(alpha: 0.88)
          : KansoColors.darkTextSecondary,
      textTertiary: highContrast
          ? KansoColors.darkTextSecondary
          : KansoColors.darkTextTertiary,
      accent: accent,
      accentSoft: accentSoft,
      statusGood: KansoColors.darkStatusGood,
      statusWarn: KansoColors.darkStatusWarn,
      statusError: KansoColors.darkStatusError,
      chartUpload: KansoColors.darkChartUpload,
      chartDownload: accentPreset == KansoAccentPreset.cobalt
          ? KansoColors.darkChartDownload
          : accent,
      highContrast: highContrast,
    );
  }

  @override
  KansoThemeTokens copyWith({
    Brightness? brightness,
    Color? canvas,
    Color? surface,
    Color? surfaceElevated,
    Color? surfaceSubtle,
    Color? borderHairline,
    Color? glassRim,
    Color? textPrimary,
    Color? textSecondary,
    Color? textTertiary,
    Color? accent,
    Color? accentSoft,
    Color? statusGood,
    Color? statusWarn,
    Color? statusError,
    Color? chartUpload,
    Color? chartDownload,
    bool? highContrast,
  }) {
    return KansoThemeTokens(
      brightness: brightness ?? this.brightness,
      canvas: canvas ?? this.canvas,
      surface: surface ?? this.surface,
      surfaceElevated: surfaceElevated ?? this.surfaceElevated,
      surfaceSubtle: surfaceSubtle ?? this.surfaceSubtle,
      borderHairline: borderHairline ?? this.borderHairline,
      glassRim: glassRim ?? this.glassRim,
      textPrimary: textPrimary ?? this.textPrimary,
      textSecondary: textSecondary ?? this.textSecondary,
      textTertiary: textTertiary ?? this.textTertiary,
      accent: accent ?? this.accent,
      accentSoft: accentSoft ?? this.accentSoft,
      statusGood: statusGood ?? this.statusGood,
      statusWarn: statusWarn ?? this.statusWarn,
      statusError: statusError ?? this.statusError,
      chartUpload: chartUpload ?? this.chartUpload,
      chartDownload: chartDownload ?? this.chartDownload,
      highContrast: highContrast ?? this.highContrast,
    );
  }

  @override
  KansoThemeTokens lerp(ThemeExtension<KansoThemeTokens>? other, double t) {
    if (other is! KansoThemeTokens) return this;
    return KansoThemeTokens(
      brightness: t < 0.5 ? brightness : other.brightness,
      canvas: Color.lerp(canvas, other.canvas, t) ?? canvas,
      surface: Color.lerp(surface, other.surface, t) ?? surface,
      surfaceElevated:
          Color.lerp(surfaceElevated, other.surfaceElevated, t) ??
              surfaceElevated,
      surfaceSubtle:
          Color.lerp(surfaceSubtle, other.surfaceSubtle, t) ?? surfaceSubtle,
      borderHairline:
          Color.lerp(borderHairline, other.borderHairline, t) ?? borderHairline,
      glassRim: Color.lerp(glassRim, other.glassRim, t) ?? glassRim,
      textPrimary: Color.lerp(textPrimary, other.textPrimary, t) ?? textPrimary,
      textSecondary:
          Color.lerp(textSecondary, other.textSecondary, t) ?? textSecondary,
      textTertiary:
          Color.lerp(textTertiary, other.textTertiary, t) ?? textTertiary,
      accent: Color.lerp(accent, other.accent, t) ?? accent,
      accentSoft: Color.lerp(accentSoft, other.accentSoft, t) ?? accentSoft,
      statusGood: Color.lerp(statusGood, other.statusGood, t) ?? statusGood,
      statusWarn: Color.lerp(statusWarn, other.statusWarn, t) ?? statusWarn,
      statusError: Color.lerp(statusError, other.statusError, t) ?? statusError,
      chartUpload: Color.lerp(chartUpload, other.chartUpload, t) ?? chartUpload,
      chartDownload:
          Color.lerp(chartDownload, other.chartDownload, t) ?? chartDownload,
      highContrast: t < 0.5 ? highContrast : other.highContrast,
    );
  }
}

/// Convenience accessor for Kanso design tokens anywhere under [MaterialApp].
extension KansoThemeContextExt on BuildContext {
  KansoThemeTokens get kanso =>
      Theme.of(this).extension<KansoThemeTokens>() ?? KansoThemeTokens.light();
}
