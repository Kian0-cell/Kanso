import 'package:material_ui/material_ui.dart';

import '../kanso_colors.dart';
import '../kanso_motion.dart';
import '../kanso_spacing.dart';

/// Solid content-layer card (`GlassSurfaceStyle.solid` philosophy) with subtle
/// top specular highlight, tactile hover border brightening, and crisp
/// concentric corners (`R_outer = R_inner + padding`).
class KansoSolidCard extends StatefulWidget {
  const KansoSolidCard({
    super.key,
    required this.child,
    this.padding = const EdgeInsets.all(KansoSpacing.s16),
    this.borderRadius = KansoRadii.card,
    this.onTap,
    this.subtle = false,
    this.bordered = true,
    this.selected = false,
    this.glowColor,
  });

  final Widget child;
  final EdgeInsetsGeometry padding;
  final double borderRadius;
  final VoidCallback? onTap;
  final bool subtle;
  final bool bordered;
  final bool selected;
  final Color? glowColor;

  @override
  State<KansoSolidCard> createState() => _KansoSolidCardState();
}

class _KansoSolidCardState extends State<KansoSolidCard> {
  bool _hovered = false;
  bool _pressed = false;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final hairline = KansoRadii.hairlineWidth(context);
    final radius = BorderRadius.circular(widget.borderRadius);
    final disableAnim = MediaQuery.disableAnimationsOf(context);
    final baseFill = widget.subtle ? t.surfaceSubtle : t.surface;
    final fill = (_hovered && widget.onTap != null && !widget.subtle)
        ? t.surfaceElevated
        : baseFill;

    final borderColor = widget.selected
        ? t.accent.withValues(alpha: t.isDark ? 0.62 : 0.50)
        : (_hovered && widget.onTap != null
            ? t.accent.withValues(alpha: t.isDark ? 0.34 : 0.28)
            : t.borderHairline);

    final shadows = <BoxShadow>[
      if (widget.glowColor != null)
        BoxShadow(
          color: widget.glowColor!.withValues(alpha: t.isDark ? 0.16 : 0.10),
          blurRadius: 32,
          spreadRadius: -4,
          offset: const Offset(0, 8),
        )
      else if (_hovered && widget.onTap != null)
        BoxShadow(
          color: t.accent.withValues(alpha: t.isDark ? 0.12 : 0.08),
          blurRadius: 20,
          spreadRadius: -6,
          offset: const Offset(0, 6),
        )
      else if (!t.isDark && !widget.subtle)
        BoxShadow(
          color: KansoColors.lightTextPrimary.withValues(alpha: 0.04),
          blurRadius: 16,
          offset: const Offset(0, 4),
        ),
    ];

    final decoration = BoxDecoration(
      color: fill,
      borderRadius: radius,
      border: widget.bordered
          ? Border.all(
              color: borderColor,
              width: widget.selected ? hairline * 1.3 : hairline,
            )
          : null,
      gradient: t.isDark && !widget.subtle
          ? LinearGradient(
              begin: Alignment.topLeft,
              end: Alignment.bottomRight,
              colors: <Color>[
                t.textPrimary.withValues(alpha: _hovered ? 0.048 : 0.028),
                KansoColors.transparent,
              ],
              stops: const <double>[0.0, 0.38],
            )
          : null,
      boxShadow: shadows,
    );

    if (widget.onTap == null) {
      return MouseRegion(
        onEnter: (_) {
          if (widget.glowColor != null) setState(() => _hovered = true);
        },
        onExit: (_) {
          if (_hovered) setState(() => _hovered = false);
        },
        child: AnimatedContainer(
          duration: disableAnim ? Duration.zero : KansoMotion.durationFast,
          curve: KansoMotion.curveEaseOut,
          decoration: decoration,
          child: Padding(padding: widget.padding, child: widget.child),
        ),
      );
    }

    return MouseRegion(
      cursor: SystemMouseCursors.click,
      onEnter: (_) => setState(() => _hovered = true),
      onExit: (_) => setState(() {
        _hovered = false;
        _pressed = false;
      }),
      child: GestureDetector(
        onTapDown: (_) => setState(() => _pressed = true),
        onTapCancel: () => setState(() => _pressed = false),
        onTapUp: (_) {
          setState(() => _pressed = false);
          widget.onTap?.call();
        },
        child: AnimatedSlide(
          offset: (_hovered && !_pressed && !disableAnim)
              ? const Offset(0, -0.012)
              : Offset.zero,
          duration: disableAnim ? Duration.zero : KansoMotion.durationFast,
          curve: KansoMotion.curveEaseOut,
          child: AnimatedScale(
            scale: (_pressed && !disableAnim) ? 0.978 : 1.0,
            duration: disableAnim
                ? Duration.zero
                : (_pressed
                    ? KansoMotion.durationPress
                    : const Duration(milliseconds: 220)),
            curve: _pressed ? KansoMotion.curveEaseOut : Curves.easeOutBack,
            child: AnimatedContainer(
              duration: disableAnim ? Duration.zero : KansoMotion.durationFast,
              curve: KansoMotion.curveEaseOut,
              decoration: decoration,
              child: Padding(padding: widget.padding, child: widget.child),
            ),
          ),
        ),
      ),
    );
  }
}
