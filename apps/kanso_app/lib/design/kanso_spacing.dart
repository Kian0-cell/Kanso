import 'dart:io' show Platform;

import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:flutter/widgets.dart';

/// 4pt grid spacing constants (ARCHITECTURE.md §10.4).
class KansoSpacing {
  KansoSpacing._();

  static const double s4 = 4;
  static const double s8 = 8;
  static const double s12 = 12;
  static const double s16 = 16;
  static const double s20 = 20;
  static const double s24 = 24;

  static const double sidebarExpanded = 188;
  static const double sidebarCollapsed = 62;
  static const double settingsNavWidth = 200;
  static const double settingsFormMaxWidth = 680;

  /// Minimum interactive hit targets (iOS 44pt, Windows 32px / 36px primary).
  static double get minTouchTarget {
    if (!kIsWeb && Platform.isWindows) return 32;
    return 44;
  }

  static double get primaryControlHeight {
    if (!kIsWeb && Platform.isWindows) return 36;
    return 44;
  }
}

/// Corner radii adhering to concentricity: `R_outer = R_inner + padding`.
class KansoRadii {
  KansoRadii._();

  static const double outer = 24;
  static const double card = 20;
  static const double inner = 14;
  static const double control = 12;
  static const double pill = 999;

  /// Compute an inner radius that stays strictly concentric with [outerRadius].
  static double concentricInner(double outerRadius, double padding) {
    final v = outerRadius - padding;
    return v < 0 ? 0 : v;
  }

  /// Align a logical dimension (such as a `1px` hairline or `6px` status dot)
  /// to physical pixels for sharp rendering at `124%`, `125%`, `150%` DPI.
  static double snapToPixel(BuildContext context, double logical) {
    final dpr = MediaQuery.devicePixelRatioOf(context);
    if (dpr <= 0) return logical;
    return (logical * dpr).roundToDouble() / dpr;
  }

  /// Crisp hairline stroke width: `0.5pt` on iOS, `1px`-snapped on Windows.
  static double hairlineWidth(BuildContext context) {
    final base = (!kIsWeb && Platform.isWindows) ? 1.0 : 0.5;
    final snapped = snapToPixel(context, base);
    final dpr = MediaQuery.devicePixelRatioOf(context);
    final minPhysical = dpr > 0 ? 1.0 / dpr : base;
    return snapped < minPhysical ? minPhysical : snapped;
  }
}

/// Continuous-curvature Squircle shapes (`RoundedSuperellipseBorder`) for
/// native Apple/Linear-grade card, popover, and sheet silhouettes.
class KansoShapes {
  KansoShapes._();

  static RoundedSuperellipseBorder squircle(
    double radius, {
    BorderSide side = BorderSide.none,
  }) =>
      RoundedSuperellipseBorder(
        borderRadius: BorderRadius.circular(radius),
        side: side,
      );
}
