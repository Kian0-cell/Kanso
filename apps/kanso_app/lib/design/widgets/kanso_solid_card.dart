import 'dart:math' as math;

import 'package:material_ui/material_ui.dart';

import '../kanso_colors.dart';
import '../kanso_motion.dart';
import '../kanso_spacing.dart';

/// Clean studio-grade Bento card (`awesmos.com` + `boardui.com` + `originkit.dev`):
/// - Crisp hairline border brightening & spring lift on interactive hover (no cloudy cursor blob)
/// - Optional **orbiting neon border beam** (`enableBorderBeam`) for active Hero / Analytics cards
class KansoSolidCard extends StatefulWidget {
  const KansoSolidCard({
    super.key,
    required this.child,
    this.padding = const EdgeInsets.all(KansoSpacing.s16),
    this.borderRadius = KansoRadii.card,
    this.onTap,
    this.subtle = false,
    this.bordered = false,
    this.selected = false,
    this.glowColor,
    this.enableBorderBeam = false,
  });

  final Widget child;
  final EdgeInsetsGeometry padding;
  final double borderRadius;
  final VoidCallback? onTap;
  final bool subtle;
  final bool bordered;
  final bool selected;
  final Color? glowColor;
  final bool enableBorderBeam;

  @override
  State<KansoSolidCard> createState() => _KansoSolidCardState();
}

class _KansoSolidCardState extends State<KansoSolidCard>
    with SingleTickerProviderStateMixin {
  bool _hovered = false;
  bool _pressed = false;
  Offset? _hoverPos;
  AnimationController? _beamCtrl;

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _syncBeam();
  }

  @override
  void didUpdateWidget(covariant KansoSolidCard oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.enableBorderBeam != widget.enableBorderBeam) {
      _syncBeam();
    }
  }

  void _syncBeam() {
    final disableAnim = mounted ? MediaQuery.disableAnimationsOf(context) : true;
    if (widget.enableBorderBeam && !disableAnim) {
      _beamCtrl ??= AnimationController(
        vsync: this,
        duration: const Duration(milliseconds: 5600),
      );
      if (!_beamCtrl!.isAnimating) {
        _beamCtrl!.repeat();
      }
    } else {
      _beamCtrl?.stop();
    }
  }

  @override
  void dispose() {
    _beamCtrl?.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final hairline = KansoRadii.hairlineWidth(context);
    final disableAnim = MediaQuery.disableAnimationsOf(context);
    final baseFill = widget.subtle ? t.surfaceSubtle : t.surface;
    final liftedFill = (_hovered && widget.onTap != null && !widget.subtle)
        ? t.surfaceElevated
        : baseFill;
    final fill = widget.selected
        ? Color.alphaBlend(
            t.accent.withValues(alpha: t.isDark ? 0.10 : 0.065),
            liftedFill,
          )
        : liftedFill;

    final accentTint = widget.glowColor ?? t.accent;
    final showBorder = !widget.subtle ||
        widget.selected ||
        widget.bordered ||
        (_hovered && widget.onTap != null) ||
        widget.enableBorderBeam ||
        t.highContrast;
    final borderColor = widget.selected
        ? accentTint.withValues(alpha: t.isDark ? 0.72 : 0.56)
        : (_hovered && widget.onTap != null
            ? accentTint.withValues(alpha: t.isDark ? 0.45 : 0.35)
            : t.borderHairline);

    final shadows = <BoxShadow>[
      if (!widget.subtle)
        BoxShadow(
          color: (t.isDark
                  ? KansoColors.clearGlassScrim
                  : KansoColors.lightTextPrimary)
              .withValues(
            alpha: t.isDark
                ? (_hovered && widget.onTap != null ? 0.38 : 0.24)
                : (_hovered && widget.onTap != null ? 0.075 : 0.04),
          ),
          blurRadius: _hovered && widget.onTap != null ? 22 : 14,
          offset: Offset(0, _hovered && widget.onTap != null ? 6 : 4),
        ),
    ];

    final decoration = ShapeDecoration(
      color: fill,
      shape: KansoShapes.squircle(
        widget.borderRadius,
        side: showBorder
            ? BorderSide(
                color: borderColor,
                width: widget.selected ? hairline * 1.4 : hairline,
              )
            : BorderSide.none,
      ),
      shadows: shadows,
    );

    final showTopAccent =
        widget.selected || (_hovered && widget.onTap != null);

    final innerContent = Padding(padding: widget.padding, child: widget.child);
    final hasEdgeOverlay =
        (widget.enableBorderBeam && _beamCtrl != null && !disableAnim) ||
            (!disableAnim && _hoverPos != null) ||
            widget.onTap != null ||
            widget.selected;
    final cardContent = hasEdgeOverlay
        ? ClipRRect(
            borderRadius: BorderRadius.circular(widget.borderRadius),
            child: Stack(
              fit: StackFit.passthrough,
              children: <Widget>[
                if (widget.enableBorderBeam && _beamCtrl != null && !disableAnim)
                  Positioned.fill(
                    child: IgnorePointer(
                      child: AnimatedBuilder(
                        animation: _beamCtrl!,
                        builder: (context, _) {
                          return CustomPaint(
                            painter: _BorderBeamPainter(
                              phase: _beamCtrl!.value,
                              color: accentTint,
                              secondary: t.accent,
                              borderRadius: widget.borderRadius,
                              isDark: t.isDark,
                            ),
                          );
                        },
                      ),
                    ),
                  ),
                innerContent,
                // Hover.dev 1.35px precision edge-light perimeter tracking (zero interior wash)
                if (!disableAnim && _hoverPos != null)
                  Positioned.fill(
                    child: IgnorePointer(
                      child: CustomPaint(
                        painter: _EdgeLightBorderPainter(
                          cursor: _hoverPos!,
                          color: accentTint,
                          borderRadius: widget.borderRadius,
                          isDark: t.isDark,
                        ),
                      ),
                    ),
                  ),
                // Hover.dev / BoardUI crisp top luminous accent hairline (zero cloudy blob)
                Positioned(
                  top: 0,
                  left: 16,
                  right: 16,
                  child: IgnorePointer(
                    child: AnimatedOpacity(
                      opacity: showTopAccent ? 1.0 : 0.0,
                      duration: disableAnim
                          ? Duration.zero
                          : const Duration(milliseconds: 180),
                      curve: KansoMotion.curveEaseOut,
                      child: Container(
                        height: 1.5,
                        decoration: BoxDecoration(
                          gradient: LinearGradient(
                            colors: <Color>[
                              accentTint.withValues(alpha: 0.0),
                              accentTint.withValues(
                                alpha: widget.selected ? 0.95 : 0.72,
                              ),
                              accentTint.withValues(alpha: 0.0),
                            ],
                          ),
                        ),
                      ),
                    ),
                  ),
                ),
              ],
            ),
          )
        : innerContent;

    if (widget.onTap == null) {
      return MouseRegion(
        onHover: disableAnim
            ? null
            : (e) => setState(() => _hoverPos = e.localPosition),
        onExit: disableAnim
            ? null
            : (_) {
                if (_hoverPos != null) setState(() => _hoverPos = null);
              },
        child: Container(
          decoration: decoration,
          child: cardContent,
        ),
      );
    }

    return MouseRegion(
      cursor: SystemMouseCursors.click,
      onEnter: (_) => setState(() => _hovered = true),
      onHover: disableAnim
          ? null
          : (e) => setState(() => _hoverPos = e.localPosition),
      onExit: (_) => setState(() {
        _hovered = false;
        _pressed = false;
        _hoverPos = null;
      }),
      child: GestureDetector(
        onTapDown: (_) => setState(() => _pressed = true),
        onTapCancel: () => setState(() => _pressed = false),
        onTapUp: (_) {
          setState(() => _pressed = false);
          widget.onTap?.call();
        },
        child: AnimatedContainer(
          duration: disableAnim
              ? Duration.zero
              : (_pressed
                  ? KansoMotion.durationPress
                  : const Duration(milliseconds: 210)),
          curve: _pressed ? KansoMotion.curveEaseOut : Curves.easeOutCubic,
          transformAlignment: Alignment.center,
          transform: disableAnim
              ? Matrix4.identity()
              : (_pressed
                  ? (Matrix4.identity()..scaleByDouble(0.978, 0.978, 1.0, 1.0))
                  : (_hovered
                      ? Matrix4.translationValues(0.0, -1.5, 0.0)
                      : Matrix4.identity())),
          decoration: decoration,
          child: cardContent,
        ),
      ),
    );
  }
}

class _EdgeLightBorderPainter extends CustomPainter {
  const _EdgeLightBorderPainter({
    required this.cursor,
    required this.color,
    required this.borderRadius,
    required this.isDark,
  });

  final Offset cursor;
  final Color color;
  final double borderRadius;
  final bool isDark;

  @override
  void paint(Canvas canvas, Size size) {
    if (size.width <= 4 || size.height <= 4) return;
    final rect = Offset.zero & size;
    final rrect = RRect.fromRectAndRadius(
      rect.deflate(0.75),
      Radius.circular((borderRadius - 0.75).clamp(2.0, borderRadius)),
    );
    const radius = 190.0;
    final shaderRect = Rect.fromCircle(center: cursor, radius: radius);
    final paint = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1.35
      ..shader = RadialGradient(
        colors: <Color>[
          color.withValues(alpha: isDark ? 0.68 : 0.52),
          color.withValues(alpha: isDark ? 0.22 : 0.14),
          color.withValues(alpha: 0.0),
        ],
        stops: const <double>[0.0, 0.45, 1.0],
      ).createShader(shaderRect);
    canvas.drawRRect(rrect, paint);
  }

  @override
  bool shouldRepaint(covariant _EdgeLightBorderPainter oldDelegate) {
    return oldDelegate.cursor != cursor ||
        oldDelegate.color != color ||
        oldDelegate.isDark != isDark;
  }
}

class _BorderBeamPainter extends CustomPainter {
  const _BorderBeamPainter({
    required this.phase,
    required this.color,
    required this.secondary,
    required this.borderRadius,
    required this.isDark,
  });

  final double phase;
  final Color color;
  final Color secondary;
  final double borderRadius;
  final bool isDark;

  @override
  void paint(Canvas canvas, Size size) {
    final rect = Offset.zero & size;
    final rrect = RRect.fromRectAndRadius(
      rect.deflate(0.8),
      Radius.circular(borderRadius),
    );
    final angle = phase * math.pi * 2;
    final sweep = SweepGradient(
      transform: GradientRotation(angle),
      colors: <Color>[
        color.withValues(alpha: 0.0),
        color.withValues(alpha: 0.0),
        secondary.withValues(alpha: isDark ? 0.45 : 0.32),
        color.withValues(alpha: isDark ? 0.92 : 0.72),
        color.withValues(alpha: 0.0),
      ],
      stops: const <double>[0.0, 0.68, 0.84, 0.95, 1.0],
    );
    canvas.drawRRect(
      rrect,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.5
        ..shader = sweep.createShader(rect),
    );
  }

  @override
  bool shouldRepaint(covariant _BorderBeamPainter oldDelegate) =>
      oldDelegate.phase != phase ||
      oldDelegate.color != color ||
      oldDelegate.secondary != secondary;
}
