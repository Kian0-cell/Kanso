import 'dart:async';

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
  Timer? _delayTimer;

  @override
  void initState() {
    super.initState();
    final delayMs = (widget.index.clamp(0, 8) * 36);
    if (widget.motionTier == KansoMotionTier.none || delayMs == 0) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) setState(() => _shown = true);
      });
    } else {
      _delayTimer = Timer(Duration(milliseconds: delayMs), () {
        if (mounted) setState(() => _shown = true);
      });
    }
  }

  @override
  void dispose() {
    _delayTimer?.cancel();
    super.dispose();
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
        offset: _shown ? Offset.zero : const Offset(0, 0.04),
        duration: dur,
        curve: KansoMotion.curveEaseOut,
        child: AnimatedScale(
          scale: _shown ? 1.0 : 0.985,
          duration: dur,
          curve: Curves.easeOutCubic,
          child: widget.child,
        ),
      ),
    );
  }
}

/// Living breathing status dot for active/connecting/error states.
/// Stops cleanly under `disableAnimationsOf` or [KansoMotionTier.none].
class KansoPulseDot extends StatefulWidget {
  const KansoPulseDot({
    super.key,
    required this.color,
    this.size = 7,
    this.active = true,
    this.motionTier = KansoMotionTier.standard,
  });

  final Color color;
  final double size;
  final bool active;
  final KansoMotionTier motionTier;

  @override
  State<KansoPulseDot> createState() => _KansoPulseDotState();
}

class _KansoPulseDotState extends State<KansoPulseDot>
    with SingleTickerProviderStateMixin {
  late final AnimationController _ctrl;

  @override
  void initState() {
    super.initState();
    _ctrl = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 1600),
    );
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _sync();
  }

  @override
  void didUpdateWidget(covariant KansoPulseDot oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.active != widget.active ||
        oldWidget.motionTier != widget.motionTier) {
      _sync();
    }
  }

  void _sync() {
    final disabled = widget.motionTier == KansoMotionTier.none ||
        MediaQuery.disableAnimationsOf(context);
    if (widget.active && !disabled) {
      if (!_ctrl.isAnimating) _ctrl.repeat();
    } else {
      _ctrl.stop();
      _ctrl.value = 0;
    }
  }

  @override
  void dispose() {
    _ctrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return SizedBox(
      width: widget.size * 2.2,
      height: widget.size * 2.2,
      child: Stack(
        alignment: Alignment.center,
        children: <Widget>[
          if (widget.active)
            AnimatedBuilder(
              animation: _ctrl,
              builder: (context, _) {
                final v = _ctrl.value;
                return Transform.scale(
                  scale: 0.7 + v * 1.4,
                  child: Container(
                    width: widget.size,
                    height: widget.size,
                    decoration: BoxDecoration(
                      shape: BoxShape.circle,
                      color: widget.color.withValues(alpha: (1.0 - v) * 0.45),
                    ),
                  ),
                );
              },
            ),
          Container(
            width: widget.size,
            height: widget.size,
            decoration: BoxDecoration(
              shape: BoxShape.circle,
              color: widget.color,
              boxShadow: widget.active
                  ? <BoxShadow>[
                      BoxShadow(
                        color: widget.color.withValues(alpha: 0.45),
                        blurRadius: 6,
                      ),
                    ]
                  : const <BoxShadow>[],
            ),
          ),
        ],
      ),
    );
  }
}
