import 'dart:math' as math;

import 'package:material_ui/material_ui.dart';

import '../kanso_colors.dart';
import '../kanso_motion.dart';
import '../kanso_spacing.dart';
import '../kanso_typography.dart';
import 'kanso_power_switch.dart';

/// High-impact procedural liquid plasma/aurora orb (`orbui.dev` inspired)
/// with 3 orbiting internal color lobes, specular glass crescent, and rotating
/// energy filament rings. Designed to stand cleanly on its own without an
/// obscuring icon on top.
class KansoStatusOrb extends StatefulWidget {
  const KansoStatusOrb({
    super.key,
    required this.state,
    this.size = 52,
    this.motionTier = KansoMotionTier.standard,
  });

  final KansoConnectionVisualState state;
  final double size;
  final KansoMotionTier motionTier;

  @override
  State<KansoStatusOrb> createState() => _KansoStatusOrbState();
}

class _KansoStatusOrbState extends State<KansoStatusOrb>
    with SingleTickerProviderStateMixin {
  late final AnimationController _ctrl;

  @override
  void initState() {
    super.initState();
    _ctrl = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 5200),
    );
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _sync();
  }

  @override
  void didUpdateWidget(covariant KansoStatusOrb oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.state != widget.state ||
        oldWidget.motionTier != widget.motionTier) {
      _sync();
    }
  }

  void _sync() {
    final disabled = widget.motionTier == KansoMotionTier.none ||
        MediaQuery.disableAnimationsOf(context);
    final shouldAnimate = !disabled &&
        widget.state != KansoConnectionVisualState.disconnected;
    if (shouldAnimate) {
      final targetDur = switch (widget.state) {
        KansoConnectionVisualState.connecting =>
          const Duration(milliseconds: 1800),
        KansoConnectionVisualState.connected =>
          const Duration(milliseconds: 4800),
        KansoConnectionVisualState.error =>
          const Duration(milliseconds: 2200),
        KansoConnectionVisualState.disconnected =>
          const Duration(milliseconds: 8000),
      };
      if (_ctrl.duration != targetDur) {
        _ctrl.duration = targetDur;
      }
      if (!_ctrl.isAnimating) {
        _ctrl.repeat();
      }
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
    final t = context.kanso;
    final (primary, secondary, tertiary) = switch (widget.state) {
      KansoConnectionVisualState.connected => (
          t.statusGood,
          t.accent,
          t.chartDownload,
        ),
      KansoConnectionVisualState.connecting => (
          t.statusWarn,
          t.accent,
          t.chartUpload,
        ),
      KansoConnectionVisualState.error => (
          t.statusError,
          t.statusWarn,
          t.accent,
        ),
      KansoConnectionVisualState.disconnected => (
          t.accent,
          t.textTertiary,
          t.surfaceElevated,
        ),
    };

    return RepaintBoundary(
      child: SizedBox(
        width: widget.size,
        height: widget.size,
        child: AnimatedBuilder(
          animation: _ctrl,
          builder: (context, _) {
            return CustomPaint(
              painter: _StatusOrbPainter(
                phase: _ctrl.value,
                state: widget.state,
                primary: primary,
                secondary: secondary,
                tertiary: tertiary,
                rimColor: t.glassRim,
                isDark: t.isDark,
              ),
            );
          },
        ),
      ),
    );
  }
}

class _StatusOrbPainter extends CustomPainter {
  const _StatusOrbPainter({
    required this.phase,
    required this.state,
    required this.primary,
    required this.secondary,
    required this.tertiary,
    required this.rimColor,
    required this.isDark,
  });

  final double phase;
  final KansoConnectionVisualState state;
  final Color primary;
  final Color secondary;
  final Color tertiary;
  final Color rimColor;
  final bool isDark;

  @override
  void paint(Canvas canvas, Size size) {
    final center = Offset(size.width / 2, size.height / 2);
    final r = math.min(size.width, size.height) / 2;
    final angle = phase * math.pi * 2;
    final isLive = state != KansoConnectionVisualState.disconnected;
    final coreR = r * 0.78;

    // 1. Rich atmospheric outer bloom halo
    final breath = isLive ? (0.34 + 0.12 * math.sin(angle)) : 0.14;
    canvas.drawCircle(
      center,
      r * 1.24,
      Paint()
        ..shader = RadialGradient(
          colors: <Color>[
            primary.withValues(alpha: breath),
            secondary.withValues(alpha: breath * 0.45),
            primary.withValues(alpha: 0.0),
          ],
          stops: const <double>[0.18, 0.58, 1.0],
        ).createShader(Rect.fromCircle(center: center, radius: r * 1.24)),
    );

    // 2. Clipped liquid-plasma sphere with 3 counter-orbiting internal color lobes
    canvas.save();
    canvas.clipPath(
      Path()..addOval(Rect.fromCircle(center: center, radius: coreR)),
    );

    // Deep obsidian/glass base fill
    canvas.drawCircle(
      center,
      coreR,
      Paint()
        ..shader = RadialGradient(
          center: const Alignment(-0.25, -0.3),
          radius: 1.15,
          colors: <Color>[
            primary.withValues(alpha: isLive ? 0.95 : 0.48),
            secondary.withValues(alpha: isLive ? 0.85 : 0.34),
            tertiary.withValues(alpha: isDark ? 0.92 : 0.68),
          ],
        ).createShader(Rect.fromCircle(center: center, radius: coreR)),
    );

    // Orbiting internal plasma lobe A
    final lobeA = center +
        Offset(
          coreR * 0.42 * math.cos(angle),
          coreR * 0.42 * math.sin(angle),
        );
    canvas.drawCircle(
      lobeA,
      coreR * 0.82,
      Paint()
        ..shader = RadialGradient(
          colors: <Color>[
            primary.withValues(alpha: isLive ? 0.92 : 0.42),
            primary.withValues(alpha: 0.0),
          ],
        ).createShader(Rect.fromCircle(center: lobeA, radius: coreR * 0.82)),
    );

    // Orbiting internal plasma lobe B
    final lobeB = center +
        Offset(
          coreR * 0.45 * math.cos(-angle * 1.3 + 2.1),
          coreR * 0.45 * math.sin(-angle * 1.3 + 2.1),
        );
    canvas.drawCircle(
      lobeB,
      coreR * 0.78,
      Paint()
        ..shader = RadialGradient(
          colors: <Color>[
            tertiary.withValues(alpha: isLive ? 0.85 : 0.35),
            tertiary.withValues(alpha: 0.0),
          ],
        ).createShader(Rect.fromCircle(center: lobeB, radius: coreR * 0.78)),
    );

    // Luminous inner core highlight (glass specular dome)
    final specCenter = center + Offset(-coreR * 0.30, -coreR * 0.32);
    canvas.drawCircle(
      specCenter,
      coreR * 0.48,
      Paint()
        ..shader = RadialGradient(
          colors: <Color>[
            KansoColors.darkTextPrimary.withValues(alpha: isLive ? 0.65 : 0.35),
            KansoColors.darkTextPrimary.withValues(alpha: 0.0),
          ],
        ).createShader(Rect.fromCircle(center: specCenter, radius: coreR * 0.48)),
    );
    canvas.restore();

    // 3. Rotating outer energy filament arcs
    final arcRadius = coreR + 3.0;
    final arcRect = Rect.fromCircle(center: center, radius: arcRadius);
    if (state == KansoConnectionVisualState.connecting) {
      canvas.drawArc(
        arcRect,
        angle,
        math.pi * 0.95,
        false,
        Paint()
          ..color = primary
          ..strokeWidth = 2.4
          ..strokeCap = StrokeCap.round
          ..style = PaintingStyle.stroke,
      );
      canvas.drawArc(
        arcRect,
        angle + math.pi,
        math.pi * 0.55,
        false,
        Paint()
          ..color = secondary.withValues(alpha: 0.8)
          ..strokeWidth = 1.8
          ..strokeCap = StrokeCap.round
          ..style = PaintingStyle.stroke,
      );
    } else if (isLive) {
      canvas.drawArc(
        arcRect,
        angle,
        math.pi * 0.65,
        false,
        Paint()
          ..color = primary.withValues(alpha: 0.72)
          ..strokeWidth = 1.6
          ..strokeCap = StrokeCap.round
          ..style = PaintingStyle.stroke,
      );
      canvas.drawArc(
        arcRect,
        -angle + math.pi * 0.8,
        math.pi * 0.45,
        false,
        Paint()
          ..color = secondary.withValues(alpha: 0.55)
          ..strokeWidth = 1.3
          ..strokeCap = StrokeCap.round
          ..style = PaintingStyle.stroke,
      );
    }

    // Crisp glass rim
    canvas.drawCircle(
      center,
      coreR,
      Paint()
        ..color = (isLive ? primary : rimColor).withValues(alpha: 0.55)
        ..strokeWidth = 1.1
        ..style = PaintingStyle.stroke,
    );
  }

  @override
  bool shouldRepaint(covariant _StatusOrbPainter oldDelegate) =>
      oldDelegate.phase != phase ||
      oldDelegate.state != state ||
      oldDelegate.primary != primary ||
      oldDelegate.secondary != secondary;
}

/// Fluid procedural mesh-gradient + aurora ribbon shader (`shaders.paper.design` inspired)
/// with counter-orbiting harmonic fields and precision dot-grid texture.
class KansoMeshAuraBackground extends StatefulWidget {
  const KansoMeshAuraBackground({
    super.key,
    required this.child,
    this.active = false,
    this.tint,
    this.borderRadius = KansoRadii.card,
    this.motionTier = KansoMotionTier.standard,
  });

  final Widget child;
  final bool active;
  final Color? tint;
  final double borderRadius;
  final KansoMotionTier motionTier;

  @override
  State<KansoMeshAuraBackground> createState() =>
      _KansoMeshAuraBackgroundState();
}

class _KansoMeshAuraBackgroundState extends State<KansoMeshAuraBackground>
    with SingleTickerProviderStateMixin {
  late final AnimationController _ctrl;

  @override
  void initState() {
    super.initState();
    _ctrl = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 8500),
    );
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _sync();
  }

  @override
  void didUpdateWidget(covariant KansoMeshAuraBackground oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.active != widget.active ||
        oldWidget.motionTier != widget.motionTier) {
      _sync();
    }
  }

  void _sync() {
    final disabled = widget.motionTier != KansoMotionTier.standard ||
        MediaQuery.disableAnimationsOf(context);
    if (widget.active && !disabled) {
      if (!_ctrl.isAnimating) {
        _ctrl.repeat();
      }
    } else {
      _ctrl.stop();
    }
  }

  @override
  void dispose() {
    _ctrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final primary = widget.tint ?? (widget.active ? t.statusGood : t.accent);
    final secondary = t.accent;
    final tertiary = t.chartUpload;
    return ClipRRect(
      borderRadius: BorderRadius.circular(widget.borderRadius),
      child: Stack(
        fit: StackFit.passthrough,
        children: <Widget>[
          Positioned.fill(
            child: IgnorePointer(
              child: RepaintBoundary(
                child: AnimatedBuilder(
                  animation: _ctrl,
                  builder: (context, _) {
                    return CustomPaint(
                      painter: _MeshAuraPainter(
                        phase: _ctrl.value,
                        primary: primary,
                        secondary: secondary,
                        tertiary: tertiary,
                        dotColor: t.glassRim,
                        active: widget.active,
                        isDark: t.isDark,
                      ),
                    );
                  },
                ),
              ),
            ),
          ),
          widget.child,
        ],
      ),
    );
  }
}

class _MeshAuraPainter extends CustomPainter {
  const _MeshAuraPainter({
    required this.phase,
    required this.primary,
    required this.secondary,
    required this.tertiary,
    required this.dotColor,
    required this.active,
    required this.isDark,
  });

  final double phase;
  final Color primary;
  final Color secondary;
  final Color tertiary;
  final Color dotColor;
  final bool active;
  final bool isDark;

  @override
  void paint(Canvas canvas, Size size) {
    final angle = phase * math.pi * 2;
    final alphaBase =
        active ? (isDark ? 0.28 : 0.16) : (isDark ? 0.13 : 0.08);

    // Mesh lobe 1: top-left aurora field
    final c1 = Offset(
      size.width * (0.14 + 0.08 * math.cos(angle)),
      size.height * (0.18 + 0.12 * math.sin(angle)),
    );
    final r1 = size.shortestSide * 1.25;
    canvas.drawCircle(
      c1,
      r1,
      Paint()
        ..shader = RadialGradient(
          colors: <Color>[
            primary.withValues(alpha: alphaBase),
            primary.withValues(alpha: alphaBase * 0.28),
            primary.withValues(alpha: 0.0),
          ],
          stops: const <double>[0.0, 0.55, 1.0],
        ).createShader(Rect.fromCircle(center: c1, radius: r1)),
    );

    // Mesh lobe 2: right-center counter-orbiting indigo/accent field
    final c2 = Offset(
      size.width * (0.86 + 0.07 * math.sin(angle)),
      size.height * (0.50 + 0.14 * math.cos(angle)),
    );
    final r2 = size.shortestSide * 1.18;
    canvas.drawCircle(
      c2,
      r2,
      Paint()
        ..shader = RadialGradient(
          colors: <Color>[
            secondary.withValues(alpha: alphaBase * 0.92),
            secondary.withValues(alpha: 0.0),
          ],
        ).createShader(Rect.fromCircle(center: c2, radius: r2)),
    );

    // Mesh lobe 3: subtle warm/violet lower-center harmonic
    final c3 = Offset(
      size.width * (0.52 + 0.12 * math.cos(angle * 0.5 + 1.4)),
      size.height * (0.95 + 0.06 * math.sin(angle)),
    );
    final r3 = size.shortestSide * 0.95;
    canvas.drawCircle(
      c3,
      r3,
      Paint()
        ..shader = RadialGradient(
          colors: <Color>[
            tertiary.withValues(alpha: alphaBase * 0.55),
            tertiary.withValues(alpha: 0.0),
          ],
        ).createShader(Rect.fromCircle(center: c3, radius: r3)),
    );

    // Flowing sine aurora ribbon across background
    final wavePath = Path();
    final midY = size.height * 0.52;
    for (var x = 0.0; x <= size.width; x += 14) {
      final normX = x / math.max(1.0, size.width);
      final y = midY +
          math.sin(normX * math.pi * 2.2 + angle) * (size.height * 0.14) +
          math.cos(normX * math.pi * 1.3 - angle * 0.7) * (size.height * 0.07);
      if (x == 0) {
        wavePath.moveTo(x, y);
      } else {
        wavePath.lineTo(x, y);
      }
    }
    canvas.drawPath(
      wavePath,
      Paint()
        ..shader = LinearGradient(
          colors: <Color>[
            primary.withValues(alpha: 0.0),
            primary.withValues(alpha: active ? 0.24 : 0.12),
            secondary.withValues(alpha: active ? 0.22 : 0.10),
            secondary.withValues(alpha: 0.0),
          ],
        ).createShader(Offset.zero & size)
        ..strokeWidth = 2.0
        ..style = PaintingStyle.stroke,
    );

    // Precision micro-dot grid in upper-right quadrant
    final dotPaint = Paint()
      ..color = dotColor.withValues(alpha: isDark ? 0.34 : 0.24);
    const step = 16.0;
    for (var x = size.width * 0.52; x < size.width - 6; x += step) {
      for (var y = 10.0; y < size.height * 0.72; y += step) {
        canvas.drawCircle(Offset(x, y), 1.0, dotPaint);
      }
    }
  }

  @override
  bool shouldRepaint(covariant _MeshAuraPainter oldDelegate) =>
      oldDelegate.phase != phase ||
      oldDelegate.primary != primary ||
      oldDelegate.secondary != secondary ||
      oldDelegate.active != active;
}

/// Animated status badge with crisp angled specular light sheen (`originkit.dev` inspired).
class KansoShimmerBadge extends StatefulWidget {
  const KansoShimmerBadge({
    super.key,
    required this.label,
    required this.color,
    this.active = false,
    this.leading,
    this.motionTier = KansoMotionTier.standard,
  });

  final String label;
  final Color color;
  final bool active;
  final Widget? leading;
  final KansoMotionTier motionTier;

  @override
  State<KansoShimmerBadge> createState() => _KansoShimmerBadgeState();
}

class _KansoShimmerBadgeState extends State<KansoShimmerBadge>
    with SingleTickerProviderStateMixin {
  late final AnimationController _ctrl;

  @override
  void initState() {
    super.initState();
    _ctrl = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 2400),
    );
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _sync();
  }

  @override
  void didUpdateWidget(covariant KansoShimmerBadge oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.active != widget.active ||
        oldWidget.motionTier != widget.motionTier) {
      _sync();
    }
  }

  void _sync() {
    final disabled = widget.motionTier != KansoMotionTier.standard ||
        MediaQuery.disableAnimationsOf(context);
    if (widget.active && !disabled) {
      if (!_ctrl.isAnimating) {
        _ctrl.repeat();
      }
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
    final pill = Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4.5),
      decoration: BoxDecoration(
        color: widget.color.withValues(alpha: widget.active ? 0.18 : 0.12),
        borderRadius: BorderRadius.circular(KansoRadii.pill),
        border: Border.all(
          color: widget.color.withValues(alpha: widget.active ? 0.52 : 0.20),
          width: 0.9,
        ),
        boxShadow: widget.active
            ? <BoxShadow>[
                BoxShadow(
                  color: widget.color.withValues(alpha: 0.24),
                  blurRadius: 10,
                  offset: const Offset(0, 2),
                ),
              ]
            : null,
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          if (widget.leading != null) ...<Widget>[
            widget.leading!,
            const SizedBox(width: 5),
          ],
          Text(
            widget.label,
            style: KansoTypography.badgeMicro(widget.color).copyWith(
              fontSize: 11.5,
              fontWeight: FontWeight.w700,
            ),
          ),
        ],
      ),
    );

    if (!widget.active) return pill;

    return ClipRRect(
      borderRadius: BorderRadius.circular(KansoRadii.pill),
      child: Stack(
        children: <Widget>[
          pill,
          Positioned.fill(
            child: IgnorePointer(
              child: AnimatedBuilder(
                animation: _ctrl,
                builder: (context, _) {
                  final pos = -1.4 + _ctrl.value * 3.8;
                  return DecoratedBox(
                    decoration: BoxDecoration(
                      gradient: LinearGradient(
                        begin: Alignment(pos - 0.45, -0.6),
                        end: Alignment(pos + 0.45, 0.6),
                        colors: <Color>[
                          KansoColors.darkTextPrimary.withValues(alpha: 0.0),
                          KansoColors.darkTextPrimary.withValues(alpha: 0.34),
                          KansoColors.darkTextPrimary.withValues(alpha: 0.0),
                        ],
                      ),
                    ),
                  );
                },
              ),
            ),
          ),
        ],
      ),
    );
  }
}

/// Directional shared-axis + depth-scale page transition (`transitions.dev` inspired).
///
/// Renders outgoing and incoming pages simultaneously in a stack:
/// - Incoming page emerges from depth (`scale 0.972 -> 1.0`, directional glide, fade-in).
/// - Outgoing page recedes cleanly (`scale 1.0 -> 0.978`, opposite glide, fade-out).
class KansoPageTransition extends StatelessWidget {
  const KansoPageTransition({
    super.key,
    required this.childKey,
    required this.child,
    this.direction = 1,
    this.motionTier = KansoMotionTier.standard,
  });

  final Key childKey;
  final Widget child;
  /// `1` for forward navigation (e.g. tab 0 -> 2), `-1` for backward (tab 2 -> 0).
  final int direction;
  final KansoMotionTier motionTier;

  @override
  Widget build(BuildContext context) {
    final dur = KansoMotion.effectiveDuration(
      context,
      const Duration(milliseconds: 340),
      tier: motionTier,
    );
    if (dur == Duration.zero) {
      return KeyedSubtree(key: childKey, child: child);
    }
    final dir = direction >= 0 ? 1.0 : -1.0;
    return AnimatedSwitcher(
      duration: dur,
      reverseDuration: Duration(milliseconds: (dur.inMilliseconds * 0.72).round()),
      switchInCurve: const Cubic(0.16, 1.0, 0.3, 1.0),
      switchOutCurve: Curves.easeInCubic,
      layoutBuilder: (currentChild, previousChildren) {
        return Stack(
          fit: StackFit.expand,
          children: <Widget>[
            ...previousChildren,
            ?currentChild,
          ],
        );
      },
      transitionBuilder: (widget, animation) {
        final isIncoming = widget.key == childKey;
        final slideTween = isIncoming
            ? Tween<Offset>(
                begin: Offset(0, 0.042 * dir),
                end: Offset.zero,
              )
            : Tween<Offset>(
                begin: Offset(0, -0.028 * dir),
                end: Offset.zero,
              );
        final scaleTween = isIncoming
            ? Tween<double>(begin: 0.972, end: 1.0)
            : Tween<double>(begin: 0.980, end: 1.0);
        return FadeTransition(
          opacity: animation,
          child: SlideTransition(
            position: slideTween.animate(animation),
            child: ScaleTransition(
              scale: scaleTween.animate(animation),
              child: widget,
            ),
          ),
        );
      },
      child: KeyedSubtree(key: childKey, child: child),
    );
  }
}
