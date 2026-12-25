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
    this.bordered = false,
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
    final disableAnim = MediaQuery.disableAnimationsOf(context);
    final baseFill = widget.subtle ? t.surfaceSubtle : t.surface;
    final liftedFill = (_hovered && widget.onTap != null && !widget.subtle)
        ? t.surfaceElevated
        : baseFill;
    final fill = widget.selected
        ? Color.alphaBlend(
            t.accent.withValues(alpha: t.isDark ? 0.08 : 0.055),
            liftedFill,
          )
        : liftedFill;

    final showBorder = !widget.subtle ||
        widget.selected ||
        widget.bordered ||
        (_hovered && widget.onTap != null) ||
        t.highContrast;
    final borderColor = widget.selected
        ? t.accent.withValues(alpha: t.isDark ? 0.65 : 0.52)
        : (_hovered && widget.onTap != null
            ? t.glassRim
            : t.borderHairline);

    final shadows = <BoxShadow>[
      if (!widget.subtle)
        BoxShadow(
          color: (t.isDark
                  ? KansoColors.clearGlassScrim
                  : KansoColors.lightTextPrimary)
              .withValues(
            alpha: t.isDark
                ? (_hovered && widget.onTap != null ? 0.34 : 0.22)
                : (_hovered && widget.onTap != null ? 0.065 : 0.035),
          ),
          blurRadius: _hovered && widget.onTap != null ? 22 : 14,
          offset: const Offset(0, 4),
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

    if (widget.onTap == null) {
      return Container(
        decoration: decoration,
        child: Padding(padding: widget.padding, child: widget.child),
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
        child: AnimatedScale(
          scale: disableAnim
              ? 1.0
              : (_pressed ? 0.978 : (_hovered ? 1.006 : 1.0)),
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
    );
  }
}
