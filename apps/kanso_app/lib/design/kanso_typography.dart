import 'dart:io' show Platform;

import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:material_ui/material_ui.dart';

/// Typographic scale adhering to ARCHITECTURE.md §10.4.
///
/// Every live numeric readout MUST include [FontFeature.tabularFigures].
class KansoTypography {
  KansoTypography._();

  static const List<FontFeature> tabularNums = <FontFeature>[
    FontFeature.tabularFigures(),
  ];

  static String get _sansFamily {
    if (!kIsWeb && Platform.isWindows) return 'Segoe UI Variable';
    return 'SF Pro Text';
  }

  static List<String> get _sansFallback {
    if (!kIsWeb && Platform.isWindows) {
      return const <String>['Microsoft YaHei UI', 'Segoe UI'];
    }
    return const <String>['PingFang SC', '.AppleSystemUIFont'];
  }

  static String get _monoFamily {
    if (!kIsWeb && Platform.isWindows) return 'Cascadia Mono';
    return 'SF Mono';
  }

  static List<String> get _monoFallback {
    if (!kIsWeb && Platform.isWindows) return const <String>['Consolas'];
    return const <String>['Menlo', 'monospace'];
  }

  static TextStyle metricHero(Color color) => TextStyle(
        fontFamily: _sansFamily,
        fontFamilyFallback: _sansFallback,
        fontSize: 32,
        height: 1.1,
        fontWeight: FontWeight.w600,
        letterSpacing: -0.6,
        fontFeatures: tabularNums,
        color: color,
      );

  static TextStyle titlePage(Color color) => TextStyle(
        fontFamily: _sansFamily,
        fontFamilyFallback: _sansFallback,
        fontSize: 20,
        height: 1.2,
        fontWeight: FontWeight.w600,
        letterSpacing: -0.4,
        color: color,
      );

  static TextStyle titleSection(Color color) => TextStyle(
        fontFamily: _sansFamily,
        fontFamilyFallback: _sansFallback,
        fontSize: 15,
        height: 1.3,
        fontWeight: FontWeight.w600,
        letterSpacing: -0.15,
        color: color,
      );

  static TextStyle labelOverline(Color color) => TextStyle(
        fontFamily: _sansFamily,
        fontFamilyFallback: _sansFallback,
        fontSize: 11,
        height: 1.2,
        fontWeight: FontWeight.w600,
        letterSpacing: 0.4,
        color: color,
      );

  static TextStyle bodyPrimary(Color color) => TextStyle(
        fontFamily: _sansFamily,
        fontFamilyFallback: _sansFallback,
        fontSize: 14,
        height: 1.45,
        fontWeight: FontWeight.w400,
        color: color,
      );

  static TextStyle bodySecondary(Color color) => TextStyle(
        fontFamily: _sansFamily,
        fontFamilyFallback: _sansFallback,
        fontSize: 12,
        height: 1.4,
        fontWeight: FontWeight.w400,
        color: color,
      );

  static TextStyle metricInline(Color color) => TextStyle(
        fontFamily: _sansFamily,
        fontFamilyFallback: _sansFallback,
        fontSize: 13,
        height: 1.2,
        fontWeight: FontWeight.w500,
        fontFeatures: tabularNums,
        color: color,
      );

  static TextStyle badgeMicro(Color color) => TextStyle(
        fontFamily: _sansFamily,
        fontFamilyFallback: _sansFallback,
        fontSize: 11,
        height: 1.15,
        fontWeight: FontWeight.w500,
        color: color,
      );

  static TextStyle codeMono(Color color) => TextStyle(
        fontFamily: _monoFamily,
        fontFamilyFallback: _monoFallback,
        fontSize: 12,
        height: 1.45,
        fontWeight: FontWeight.w400,
        fontFeatures: tabularNums,
        color: color,
      );
}
