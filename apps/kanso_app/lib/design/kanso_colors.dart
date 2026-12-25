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

  // Warm Washi Daylight (Japanese Washi Paper + Porcelain White + Pure Azure)
  static const Color lightCanvas = Color(0xFFF6F5F2);
  static const Color lightSurface = Color(0xFFFFFFFF);
  static const Color lightSurfaceElevated = Color(0xFFFFFFFF);
  static const Color lightSurfaceSubtle = Color(0xFFECEAE4);
  static const Color lightBorderHairline = Color(0x1218181B);
  static const Color lightGlassRim = Color(0x1E18181B);
  static const Color lightTextPrimary = Color(0xFF18181B);
  static const Color lightTextSecondary = Color(0xFF52525B);
  static const Color lightTextTertiary = Color(0xFF8A8A93);
  static const Color lightAccentCobalt = Color(0xFF2563EB);
  static const Color lightAccentSoftCobalt = Color(0x142563EB);
  static const Color lightAccentGraphite = Color(0xFF27272A);
  static const Color lightAccentSoftGraphite = Color(0x1427272A);
  static const Color lightAccentSlateTeal = Color(0xFF0D9488);
  static const Color lightAccentSoftSlateTeal = Color(0x140D9488);
  static const Color lightStatusGood = Color(0xFF16A34A);
  static const Color lightStatusWarn = Color(0xFFD97706);
  static const Color lightStatusError = Color(0xFFE11D48);
  static const Color lightChartUpload = Color(0xFF71717A);
  static const Color lightChartDownload = Color(0xFF2563EB);

  // Sumi Obsidian Dark (Pure Neutral Carbon + Crisp Glacier Azure + Vivid Jade)
  static const Color darkCanvas = Color(0xFF0A0A0C);
  static const Color darkSurface = Color(0xFF121215);
  static const Color darkSurfaceElevated = Color(0xFF1A1A1F);
  static const Color darkSurfaceSubtle = Color(0xFF222228);
  static const Color darkBorderHairline = Color(0x15FFFFFF);
  static const Color darkGlassRim = Color(0x24FFFFFF);
  static const Color darkTextPrimary = Color(0xFFF5F5F7);
  static const Color darkTextSecondary = Color(0xFFA1A1AA);
  static const Color darkTextTertiary = Color(0xFF6E6E77);
  static const Color darkAccentCobalt = Color(0xFF3898FF);
  static const Color darkAccentSoftCobalt = Color(0x223898FF);
  static const Color darkAccentGraphite = Color(0xFFE4E4E7);
  static const Color darkAccentSoftGraphite = Color(0x20E4E4E7);
  static const Color darkAccentSlateTeal = Color(0xFF2DD4BF);
  static const Color darkAccentSoftSlateTeal = Color(0x202DD4BF);
  static const Color darkStatusGood = Color(0xFF22C55E);
  static const Color darkStatusWarn = Color(0xFFF59E0B);
  static const Color darkStatusError = Color(0xFFFB7185);
  static const Color darkChartUpload = Color(0xFFA1A1AA);
  static const Color darkChartDownload = Color(0xFF38BDF8);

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
