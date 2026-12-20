import 'package:flutter/widgets.dart';

/// User-selectable motion tier (ARCHITECTURE.md §10.3 & §10.5).
enum KansoMotionTier {
  standard,
  reduced,
  none,
}

/// Physics-based spring constants and curves (`SpringDescription.withDurationAndBounce`).
class KansoMotion {
  KansoMotion._();

  static final SpringDescription springSnappy =
      SpringDescription.withDurationAndBounce(
    duration: const Duration(milliseconds: 260),
    bounce: 0.12,
  );

  static final SpringDescription springResponsive =
      SpringDescription.withDurationAndBounce(
    duration: const Duration(milliseconds: 340),
    bounce: 0.18,
  );

  static final SpringDescription springSheet =
      SpringDescription.withDurationAndBounce(
    duration: const Duration(milliseconds: 420),
    bounce: 0.08,
  );

  static const Curve curveEaseOut = Cubic(0.22, 1.0, 0.36, 1.0);

  static const Duration durationPress = Duration(milliseconds: 90);
  static const Duration durationFast = Duration(milliseconds: 140);
  static const Duration durationWinSwitch = Duration(milliseconds: 160);
  static const Duration durationTab = Duration(milliseconds: 200);
  static const Duration durationWinDetail = Duration(milliseconds: 240);
  static const Duration durationToast = Duration(milliseconds: 2000);

  /// Resolve effective duration factoring in `disableAnimationsOf` and [tier].
  static Duration effectiveDuration(
    BuildContext context,
    Duration base, {
    KansoMotionTier tier = KansoMotionTier.standard,
  }) {
    if (tier == KansoMotionTier.none ||
        MediaQuery.disableAnimationsOf(context)) {
      return Duration.zero;
    }
    if (tier == KansoMotionTier.reduced) {
      return Duration(milliseconds: (base.inMilliseconds * 0.6).round());
    }
    return base;
  }

  /// Resolve effective curve (removes overshoot under reduced motion).
  static Curve effectiveCurve(
    BuildContext context,
    Curve base, {
    KansoMotionTier tier = KansoMotionTier.standard,
  }) {
    if (tier == KansoMotionTier.none ||
        MediaQuery.disableAnimationsOf(context)) {
      return Curves.linear;
    }
    if (tier == KansoMotionTier.reduced) {
      return curveEaseOut;
    }
    return base;
  }
}
