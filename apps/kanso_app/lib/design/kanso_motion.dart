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

/// Smooth staggered entrance animation (`fade + subtle translateY`) for Bento
/// cards and lists. Automatically collapses to instant render when reduced/no
/// motion is active.
class KansoEntranceTransition extends StatefulWidget {
  const KansoEntranceTransition({
    super.key,
    required this.child,
    this.index = 0,
    this.motionTier = KansoMotionTier.standard,
  });

  final Widget child;
  final int index;
  final KansoMotionTier motionTier;

  @override
  State<KansoEntranceTransition> createState() =>
      _KansoEntranceTransitionState();
}

class _KansoEntranceTransitionState extends State<KansoEntranceTransition> {
  bool _shown = false;

  @override
  void initState() {
    super.initState();
    final delayMs = (widget.index.clamp(0, 8) * 36);
    if (widget.motionTier == KansoMotionTier.none || delayMs == 0) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) setState(() => _shown = true);
      });
    } else {
      Future<void>.delayed(Duration(milliseconds: delayMs), () {
        if (mounted) setState(() => _shown = true);
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final disableAnim = widget.motionTier == KansoMotionTier.none ||
        MediaQuery.disableAnimationsOf(context);
    if (disableAnim) {
      return widget.child;
    }
    final dur = KansoMotion.effectiveDuration(
      context,
      KansoMotion.durationWinDetail,
      tier: widget.motionTier,
    );
    return AnimatedOpacity(
      opacity: _shown ? 1.0 : 0.0,
      duration: dur,
      curve: KansoMotion.curveEaseOut,
      child: AnimatedSlide(
        offset: _shown ? Offset.zero : const Offset(0, 0.035),
        duration: dur,
        curve: KansoMotion.curveEaseOut,
        child: widget.child,
      ),
    );
  }
}
