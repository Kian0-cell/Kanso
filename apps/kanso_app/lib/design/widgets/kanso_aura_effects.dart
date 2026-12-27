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

    // 3. Rotating outer energy filament arcs + DotOrbit micro-satellites (`orbui.dev` + `shaders.paper.design`)
    if (isLive) {
      final orbitR = r * 0.95;
      for (var i = 0; i < 3; i++) {
        final theta = angle * (i == 1 ? -1.4 : 1.0) + (i * math.pi * 2 / 3);
        final sat = center +
            Offset(orbitR * math.cos(theta), orbitR * math.sin(theta));
        final satColor = i == 0 ? primary : (i == 1 ? secondary : tertiary);
        canvas.drawCircle(
          sat,
          i == 0 ? 2.1 : 1.5,
          Paint()..color = satColor.withValues(alpha: 0.9),
        );
      }
    }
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

      // OrbUI orbiting telemetry satellite particles on the energy filaments
      final satA = center +
          Offset(
            arcRadius * math.cos(angle + math.pi * 0.65),
            arcRadius * math.sin(angle + math.pi * 0.65),
          );
      canvas.drawCircle(
        satA,
        2.1,
        Paint()..color = primary.withValues(alpha: 0.95),
      );
      canvas.drawCircle(
        satA,
        5.0,
        Paint()
          ..color = primary.withValues(alpha: 0.35)
          ..maskFilter = const MaskFilter.blur(BlurStyle.normal, 3.0),
      );

      final satB = center +
          Offset(
            arcRadius * math.cos(-angle + math.pi * 1.25),
            arcRadius * math.sin(-angle + math.pi * 1.25),
          );
      canvas.drawCircle(
        satB,
        1.6,
        Paint()..color = secondary.withValues(alpha: 0.90),
      );
    }

    // Crisp Fresnel glass rim with upper-left specular highlight
    canvas.drawCircle(
      center,
      coreR,
      Paint()
        ..shader = SweepGradient(
          startAngle: 0,
          endAngle: math.pi * 2,
          transform: GradientRotation(angle * 0.4 - math.pi * 0.75),
          colors: <Color>[
            KansoColors.darkTextPrimary.withValues(alpha: isLive ? 0.55 : 0.24),
            (isLive ? primary : rimColor).withValues(alpha: 0.62),
            (isLive ? secondary : rimColor).withValues(alpha: 0.35),
            KansoColors.darkTextPrimary.withValues(alpha: isLive ? 0.55 : 0.24),
          ],
        ).createShader(Rect.fromCircle(center: center, radius: coreR))
        ..strokeWidth = 1.25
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

    // Dual counter-harmonic aurora ribbons (shaders.paper.design wave interference)
    final wavePath = Path();
    final wavePath2 = Path();
    final midY = size.height * 0.52;
    for (var x = 0.0; x <= size.width; x += 12) {
      final normX = x / math.max(1.0, size.width);
      final y1 = midY +
          math.sin(normX * math.pi * 2.2 + angle) * (size.height * 0.14) +
          math.cos(normX * math.pi * 1.3 - angle * 0.7) * (size.height * 0.07);
      final y2 = midY +
          math.cos(normX * math.pi * 1.8 - angle * 0.9) * (size.height * 0.11) +
          math.sin(normX * math.pi * 2.6 + angle * 0.5) * (size.height * 0.05);
      if (x == 0) {
        wavePath.moveTo(x, y1);
        wavePath2.moveTo(x, y2);
      } else {
        wavePath.lineTo(x, y1);
        wavePath2.lineTo(x, y2);
      }
    }
    canvas.drawPath(
      wavePath,
      Paint()
        ..shader = LinearGradient(
          colors: <Color>[
            primary.withValues(alpha: 0.0),
            primary.withValues(alpha: active ? 0.28 : 0.13),
            secondary.withValues(alpha: active ? 0.24 : 0.11),
            secondary.withValues(alpha: 0.0),
          ],
        ).createShader(Offset.zero & size)
        ..strokeWidth = 2.0
        ..style = PaintingStyle.stroke,
    );
    canvas.drawPath(
      wavePath2,
      Paint()
        ..shader = LinearGradient(
          colors: <Color>[
            tertiary.withValues(alpha: 0.0),
            tertiary.withValues(alpha: active ? 0.18 : 0.08),
            primary.withValues(alpha: active ? 0.16 : 0.07),
            primary.withValues(alpha: 0.0),
          ],
        ).createShader(Offset.zero & size)
        ..strokeWidth = 1.3
        ..style = PaintingStyle.stroke,
    );

    // Organic radial-fade micro-dot matrix in upper-right quadrant
    const step = 15.0;
    final focus = Offset(size.width * 0.88, size.height * 0.18);
    final maxDist = size.width * 0.44;
    for (var x = size.width * 0.46; x < size.width - 6; x += step) {
      for (var y = 10.0; y < size.height * 0.80; y += step) {
        final d = (Offset(x, y) - focus).distance;
        final falloff = (1.0 - (d / math.max(1.0, maxDist))).clamp(0.0, 1.0);
        if (falloff <= 0.04) continue;
        final alpha = falloff * falloff * (isDark ? 0.42 : 0.30);
        canvas.drawCircle(
          Offset(x, y),
          1.05,
          Paint()..color = dotColor.withValues(alpha: alpha),
        );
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

/// Per-page signature transitions (`transitions.dev` inspired).
///
/// Each page index gets its own distinct spatial entrance choreography so
/// switching destinations feels tangible and intentional:
/// - `0` (总览): Aperture focus zoom (`scale 0.962 -> 1.0`, upward glide)
/// - `1` (节点): Horizontal shared-axis deck slide
/// - `2` (策略组): Blueprint 3D perspective unfold (`rotateX` axial settle)
/// - `3` (洞察): Tactical telemetry diagonal sweep
/// - `4` (扩展): Radial portal bloom (`scale 0.935 -> 1.0`)
/// - `5` (设置): Precision vault drop-in
class KansoPageTransition extends StatelessWidget {
  const KansoPageTransition({
    super.key,
    required this.childKey,
    required this.child,
    this.pageIndex = 0,
    this.direction = 1,
    this.motionTier = KansoMotionTier.standard,
  });

  final Key childKey;
  final Widget child;
  final int pageIndex;
  /// `1` for forward navigation (e.g. tab 0 -> 2), `-1` for backward (tab 2 -> 0).
  final int direction;
  final KansoMotionTier motionTier;

  @override
  Widget build(BuildContext context) {
    final dur = KansoMotion.effectiveDuration(
      context,
      const Duration(milliseconds: 360),
      tier: motionTier,
    );
    if (dur == Duration.zero) {
      return KeyedSubtree(key: childKey, child: child);
    }
    final dir = direction >= 0 ? 1.0 : -1.0;
    return AnimatedSwitcher(
      duration: dur,
      reverseDuration:
          Duration(milliseconds: (dur.inMilliseconds * 0.68).round()),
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
        final idx = pageIndex.clamp(0, 5);
        return AnimatedBuilder(
          animation: animation,
          child: widget,
          builder: (context, child) {
            final v = animation.value;
            final inv = 1.0 - v;
            double dx = 0;
            double dy = 0;
            double scale = 1.0;
            double tiltX = 0.0;

            if (isIncoming) {
              switch (idx) {
                case 0: // Overview: Aperture focus zoom
                  dy = 14.0 * inv;
                  scale = 0.962 + 0.038 * v;
                case 1: // Nodes: Horizontal shared-axis deck slide
                  dx = 26.0 * dir * inv;
                  scale = 0.982 + 0.018 * v;
                case 2: // Groups: 3D Blueprint unfold
                  dy = 18.0 * inv;
                  scale = 0.974 + 0.026 * v;
                  tiltX = 0.065 * inv;
                case 3: // Insights: Tactical telemetry diagonal sweep
                  dx = 18.0 * dir * inv;
                  dy = 12.0 * inv;
                  scale = 0.976 + 0.024 * v;
                case 4: // Extensions: Radial portal bloom
                  scale = 0.935 + 0.065 * v;
                default: // Settings: Precision vault drop-in
                  dy = -14.0 * inv;
                  scale = 0.98 + 0.02 * v;
              }
            } else {
              dy = -10.0 * dir * inv;
              scale = 0.98 + 0.02 * v;
            }

            final m = Matrix4.identity()
              ..setEntry(3, 2, 0.0009)
              ..translateByDouble(dx, dy, 0.0, 1.0)
              ..rotateX(tiltX)
              ..scaleByDouble(scale, scale, 1.0, 1.0);

            return Opacity(
              opacity: v.clamp(0.0, 1.0),
              child: Transform(
                alignment: Alignment.topCenter,
                transform: m,
                child: child,
              ),
            );
          },
        );
      },
      child: KeyedSubtree(key: childKey, child: child),
    );
  }
}

/// Floating route-change HUD capsule + top luminous sweep bar (`transitions.dev`).
/// Briefly shows the destination index & title on page switch, then fades away.
class KansoRouteTransitionHud extends StatefulWidget {
  const KansoRouteTransitionHud({
    super.key,
    required this.transitionTick,
    required this.indexLabel,
    required this.title,
    required this.subtitle,
    this.motionTier = KansoMotionTier.standard,
  });

  final int transitionTick;
  final String indexLabel;
  final String title;
  final String subtitle;
  final KansoMotionTier motionTier;

  @override
  State<KansoRouteTransitionHud> createState() =>
      _KansoRouteTransitionHudState();
}

class _KansoRouteTransitionHudState extends State<KansoRouteTransitionHud>
    with SingleTickerProviderStateMixin {
  late final AnimationController _ctrl;

  @override
  void initState() {
    super.initState();
    _ctrl = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 820),
    );
  }

  @override
  void didUpdateWidget(covariant KansoRouteTransitionHud oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.transitionTick != widget.transitionTick &&
        widget.transitionTick > 0) {
      final disabled = widget.motionTier == KansoMotionTier.none ||
          MediaQuery.disableAnimationsOf(context);
      if (!disabled) {
        _ctrl.forward(from: 0.0);
      }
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
    return IgnorePointer(
      child: AnimatedBuilder(
        animation: _ctrl,
        builder: (context, _) {
          final v = _ctrl.value;
          if (v <= 0.001 || v >= 0.999) return const SizedBox.shrink();
          // Smooth in (0..0.22), hold (0.22..0.72), fade out (0.72..1.0)
          final opacity = v < 0.22
              ? (v / 0.22)
              : (v < 0.72 ? 1.0 : ((1.0 - v) / 0.28));
          final yOffset = v < 0.22
              ? -10.0 * (1.0 - v / 0.22)
              : (v >= 0.72 ? -8.0 * ((v - 0.72) / 0.28) : 0.0);
          final sweepFrac = (v / 0.78).clamp(0.0, 1.0);
          final sweepAlpha = v < 0.78 ? (1.0 - sweepFrac * 0.85) : 0.0;

          return Stack(
            children: <Widget>[
              // Top 2px luminous sweep pulse
              if (sweepAlpha > 0.01)
                Positioned(
                  top: 0,
                  left: 0,
                  right: 0,
                  child: FractionallySizedBox(
                    alignment: Alignment.centerLeft,
                    widthFactor: sweepFrac,
                    child: Container(
                      height: 2,
                      decoration: BoxDecoration(
                        gradient: LinearGradient(
                          colors: <Color>[
                            t.accent.withValues(alpha: sweepAlpha),
                            t.statusGood.withValues(alpha: sweepAlpha),
                            t.chartDownload.withValues(alpha: sweepAlpha),
                          ],
                        ),
                      ),
                    ),
                  ),
                ),
              // Floating compact destination HUD badge
              Positioned(
                top: 10,
                left: 0,
                right: 0,
                child: Center(
                  child: Opacity(
                    opacity: opacity.clamp(0.0, 1.0),
                    child: Transform.translate(
                      offset: Offset(0, yOffset),
                      child: Container(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 12,
                          vertical: 5,
                        ),
                        decoration: BoxDecoration(
                          color: t.surfaceElevated.withValues(alpha: 0.94),
                          borderRadius: BorderRadius.circular(KansoRadii.pill),
                          border: Border.all(
                            color: t.borderHairline,
                            width: 1,
                          ),
                          boxShadow: <BoxShadow>[
                            BoxShadow(
                              color: KansoColors.clearGlassScrim.withValues(
                                alpha: t.isDark ? 0.36 : 0.1,
                              ),
                              blurRadius: 18,
                              offset: const Offset(0, 6),
                            ),
                          ],
                        ),
                        child: Row(
                          mainAxisSize: MainAxisSize.min,
                          children: <Widget>[
                            Container(
                              padding: const EdgeInsets.symmetric(
                                horizontal: 6,
                                vertical: 1.5,
                              ),
                              decoration: BoxDecoration(
                                color: t.accent,
                                borderRadius: BorderRadius.circular(6),
                              ),
                              child: Text(
                                widget.indexLabel,
                                style: KansoTypography.badgeMicro(t.onAccent)
                                    .copyWith(
                                  fontSize: 9.5,
                                  fontWeight: FontWeight.w700,
                                ),
                              ),
                            ),
                            const SizedBox(width: 8),
                            Text(
                              widget.title,
                              style: KansoTypography.bodyPrimary(t.textPrimary)
                                  .copyWith(
                                fontSize: 11.5,
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                            const SizedBox(width: 6),
                            Text(
                              widget.subtitle,
                              style: KansoTypography.codeMono(t.textTertiary)
                                  .copyWith(fontSize: 10),
                            ),
                          ],
                        ),
                      ),
                    ),
                  ),
                ),
              ),
            ],
          );
        },
      ),
    );
  }
}

/// Animated luminous data conduit beam (`originkit.dev` inspired) visualizing
/// live packet traversal from inbound -> XORULE mmap -> encrypted outbound.
class KansoDataBeam extends StatefulWidget {
  const KansoDataBeam({
    super.key,
    required this.active,
    required this.inboundLabel,
    required this.engineLabel,
    required this.outboundLabel,
    this.motionTier = KansoMotionTier.standard,
  });

  final bool active;
  final String inboundLabel;
  final String engineLabel;
  final String outboundLabel;
  final KansoMotionTier motionTier;

  @override
  State<KansoDataBeam> createState() => _KansoDataBeamState();
}

class _KansoDataBeamState extends State<KansoDataBeam>
    with SingleTickerProviderStateMixin {
  late final AnimationController _ctrl;

  @override
  void initState() {
    super.initState();
    _ctrl = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 2200),
    );
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _sync();
  }

  @override
  void didUpdateWidget(covariant KansoDataBeam oldWidget) {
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
    final t = context.kanso;
    return SizedBox(
      height: 28,
      child: Stack(
        alignment: Alignment.center,
        children: <Widget>[
          Positioned.fill(
            left: 24,
            right: 24,
            child: AnimatedBuilder(
              animation: _ctrl,
              builder: (context, _) {
                return CustomPaint(
                  painter: _DataBeamPainter(
                    phase: _ctrl.value,
                    active: widget.active,
                    primary: t.accent,
                    secondary: t.statusGood,
                    trackColor: t.borderHairline,
                  ),
                );
              },
            ),
          ),
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: <Widget>[
              Flexible(
                child: _beamPill(context, widget.inboundLabel, t.textSecondary),
              ),
              const SizedBox(width: 6),
              Flexible(
                child: _beamPill(
                  context,
                  widget.engineLabel,
                  widget.active ? t.accent : t.textTertiary,
                ),
              ),
              const SizedBox(width: 6),
              Flexible(
                child: _beamPill(
                  context,
                  widget.outboundLabel,
                  widget.active ? t.statusGood : t.textTertiary,
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _beamPill(BuildContext context, String text, Color dotColor) {
    final t = context.kanso;
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 3.5),
      decoration: BoxDecoration(
        color: t.surface,
        borderRadius: BorderRadius.circular(KansoRadii.inner),
        border: Border.all(color: t.borderHairline, width: 0.9),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          Container(
            width: 5.5,
            height: 5.5,
            decoration: BoxDecoration(color: dotColor, shape: BoxShape.circle),
          ),
          const SizedBox(width: 4),
          Flexible(
            child: Text(
              text,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: KansoTypography.codeMono(t.textPrimary)
                  .copyWith(fontSize: 10, fontWeight: FontWeight.w600),
            ),
          ),
        ],
      ),
    );
  }
}

class _DataBeamPainter extends CustomPainter {
  const _DataBeamPainter({
    required this.phase,
    required this.active,
    required this.primary,
    required this.secondary,
    required this.trackColor,
  });

  final double phase;
  final bool active;
  final Color primary;
  final Color secondary;
  final Color trackColor;

  @override
  void paint(Canvas canvas, Size size) {
    final y = size.height / 2;
    final trackPaint = Paint()
      ..color = trackColor
      ..strokeWidth = 1.2
      ..style = PaintingStyle.stroke;

    // Dashed base rail
    for (var x = 0.0; x < size.width; x += 8.0) {
      canvas.drawLine(
        Offset(x, y),
        Offset((x + 4.0).clamp(0.0, size.width), y),
        trackPaint,
      );
    }

    if (!active || size.width <= 12) return;
    final headX = -size.width * 0.25 + phase * (size.width * 1.5);
    final beamW = size.width * 0.28;
    final beamRect = Rect.fromLTWH(headX - beamW, y - 2, beamW, 4);
    final beamPaint = Paint()
      ..strokeWidth = 2.2
      ..strokeCap = StrokeCap.round
      ..shader = LinearGradient(
        colors: <Color>[
          primary.withValues(alpha: 0.0),
          primary.withValues(alpha: 0.95),
          secondary.withValues(alpha: 0.95),
        ],
      ).createShader(beamRect);
    canvas.drawLine(
      Offset((headX - beamW).clamp(0.0, size.width), y),
      Offset(headX.clamp(0.0, size.width), y),
      beamPaint,
    );
  }

  @override
  bool shouldRepaint(covariant _DataBeamPainter oldDelegate) {
    return oldDelegate.phase != phase || oldDelegate.active != active;
  }
}

/// Directional horizontal shared-axis tab transition (`transitions.dev` inspired)
/// for sub-tabs, filter panels, settings categories, and master-detail swaps.
class KansoTabTransition extends StatelessWidget {
  const KansoTabTransition({
    super.key,
    required this.childKey,
    required this.child,
    this.direction = 1,
    this.motionTier = KansoMotionTier.standard,
  });

  final Key childKey;
  final Widget child;
  final int direction;
  final KansoMotionTier motionTier;

  @override
  Widget build(BuildContext context) {
    final dur = KansoMotion.effectiveDuration(
      context,
      const Duration(milliseconds: 280),
      tier: motionTier,
    );
    if (dur == Duration.zero) {
      return KeyedSubtree(key: childKey, child: child);
    }
    final dir = direction >= 0 ? 1.0 : -1.0;
    return AnimatedSwitcher(
      duration: dur,
      reverseDuration:
          Duration(milliseconds: (dur.inMilliseconds * 0.65).round()),
      switchInCurve: const Cubic(0.16, 1.0, 0.3, 1.0),
      switchOutCurve: Curves.easeInCubic,
      layoutBuilder: (currentChild, previousChildren) {
        return Stack(
          alignment: Alignment.topCenter,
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
                begin: Offset(0.036 * dir, 0),
                end: Offset.zero,
              )
            : Tween<Offset>(
                begin: Offset(-0.022 * dir, 0),
                end: Offset.zero,
              );
        final scaleTween = isIncoming
            ? Tween<double>(begin: 0.985, end: 1.0)
            : Tween<double>(begin: 0.990, end: 1.0);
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

/// One-shot choreographed staggered block entrance (`originkit.dev` + `transitions.dev`).
///
/// Gives every page a tactile cascading entrance when navigated into view:
/// subtle upward glide (`offsetY`), gentle scale settle (`0.978 -> 1.0`), and
/// crisp opacity reveal with per-index delay. Strictly one-shot so it settles
/// cleanly and never blocks reduced-motion accessibility or widget tests.
class KansoStaggeredEntrance extends StatefulWidget {
  const KansoStaggeredEntrance({
    super.key,
    required this.child,
    this.index = 0,
    this.delayStepMs = 42,
    this.durationMs = 380,
    this.offsetY = 14.0,
    this.motionTier = KansoMotionTier.standard,
  });

  final Widget child;
  final int index;
  final int delayStepMs;
  final int durationMs;
  final double offsetY;
  final KansoMotionTier motionTier;

  @override
  State<KansoStaggeredEntrance> createState() => _KansoStaggeredEntranceState();
}

class _KansoStaggeredEntranceState extends State<KansoStaggeredEntrance>
    with SingleTickerProviderStateMixin {
  late final AnimationController _ctrl;
  late final Animation<double> _curved;
  bool _started = false;

  @override
  void initState() {
    super.initState();
    final clampedIdx = widget.index.clamp(0, 8);
    final delayMs = clampedIdx * widget.delayStepMs;
    final totalMs = delayMs + widget.durationMs;
    _ctrl = AnimationController(
      vsync: this,
      duration: Duration(milliseconds: totalMs),
    );
    final startFrac = totalMs > 0 ? (delayMs / totalMs).clamp(0.0, 0.72) : 0.0;
    _curved = CurvedAnimation(
      parent: _ctrl,
      curve: Interval(
        startFrac,
        1.0,
        curve: const Cubic(0.16, 1.0, 0.3, 1.0),
      ),
    );
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    if (_started) return;
    _started = true;
    final disabled = widget.motionTier == KansoMotionTier.none ||
        MediaQuery.disableAnimationsOf(context);
    if (disabled) {
      _ctrl.value = 1.0;
    } else {
      _ctrl.forward();
    }
  }

  @override
  void dispose() {
    _ctrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return AnimatedBuilder(
      animation: _curved,
      child: widget.child,
      builder: (context, child) {
        final v = _curved.value;
        if (v >= 0.999) return child!;
        return Opacity(
          opacity: v.clamp(0.0, 1.0),
          child: Transform.translate(
            offset: Offset(0, widget.offsetY * (1.0 - v)),
            child: Transform.scale(
              scale: 0.978 + 0.022 * v,
              alignment: Alignment.topCenter,
              child: child,
            ),
          ),
        );
      },
    );
  }
}

/// Interactive hover/selection row (`hover.dev` + `bencho.dev` inspired) with
/// an expanding left kinetic accent bar, subtle surface elevation, and tactile
/// press spring — zero cloudy cursor spotlight.
class KansoInteractiveRow extends StatefulWidget {
  const KansoInteractiveRow({
    super.key,
    required this.child,
    this.onTap,
    this.selected = false,
    this.accentColor,
    this.padding = const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
    this.borderRadius = KansoRadii.control,
  });

  final Widget child;
  final VoidCallback? onTap;
  final bool selected;
  final Color? accentColor;
  final EdgeInsetsGeometry padding;
  final double borderRadius;

  @override
  State<KansoInteractiveRow> createState() => _KansoInteractiveRowState();
}

class _KansoInteractiveRowState extends State<KansoInteractiveRow> {
  bool _hovered = false;
  bool _pressed = false;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final disableAnim = MediaQuery.disableAnimationsOf(context);
    final accent = widget.accentColor ?? t.accent;
    final showBar = widget.selected || (_hovered && widget.onTap != null);

    final bg = widget.selected
        ? accent.withValues(alpha: t.isDark ? 0.14 : 0.09)
        : (_hovered && widget.onTap != null
            ? t.surfaceElevated
            : KansoColors.transparent);

    return MouseRegion(
      cursor: widget.onTap != null
          ? SystemMouseCursors.click
          : SystemMouseCursors.basic,
      onEnter: (_) => setState(() => _hovered = true),
      onExit: (_) => setState(() {
        _hovered = false;
        _pressed = false;
      }),
      child: GestureDetector(
        behavior: HitTestBehavior.opaque,
        onTapDown: widget.onTap != null ? (_) => setState(() => _pressed = true) : null,
        onTapCancel: widget.onTap != null ? () => setState(() => _pressed = false) : null,
        onTapUp: widget.onTap != null
            ? (_) {
                setState(() => _pressed = false);
                widget.onTap?.call();
              }
            : null,
        child: AnimatedScale(
          scale: (_pressed && !disableAnim) ? 0.985 : 1.0,
          duration: disableAnim ? Duration.zero : KansoMotion.durationPress,
          curve: KansoMotion.curveEaseOut,
          child: AnimatedContainer(
            duration: disableAnim ? Duration.zero : KansoMotion.durationFast,
            curve: KansoMotion.curveEaseOut,
            decoration: BoxDecoration(
              color: bg,
              borderRadius: BorderRadius.circular(widget.borderRadius),
              border: Border.all(
                color: widget.selected
                    ? accent.withValues(alpha: 0.42)
                    : (_hovered && widget.onTap != null
                        ? t.borderHairline
                        : KansoColors.transparent),
                width: KansoRadii.hairlineWidth(context),
              ),
            ),
            child: Stack(
              alignment: Alignment.centerLeft,
              children: <Widget>[
                Padding(padding: widget.padding, child: widget.child),
                Positioned(
                  left: 2,
                  child: AnimatedContainer(
                    duration: disableAnim
                        ? Duration.zero
                        : const Duration(milliseconds: 220),
                    curve: Curves.easeOutBack,
                    width: 3.0,
                    height: showBar ? 18.0 : 0.0,
                    decoration: BoxDecoration(
                      color: accent,
                      borderRadius: BorderRadius.circular(KansoRadii.pill),
                      boxShadow: showBar
                          ? <BoxShadow>[
                              BoxShadow(
                                color: accent.withValues(alpha: 0.55),
                                blurRadius: 6,
                              ),
                            ]
                          : null,
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
