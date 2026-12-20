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
    final radius = BorderRadius.circular(widget.borderRadius);
    final disableAnim = MediaQuery.disableAnimationsOf(context);
    final baseFill = widget.subtle ? t.surfaceSubtle : t.surface;
    final fill = (_hovered && widget.onTap != null && !widget.subtle)
        ? t.surfaceElevated
        : baseFill;

    final showBorder = widget.selected ||
        widget.bordered ||
        (_hovered && widget.onTap != null) ||
        t.highContrast;
    final borderColor = widget.selected
        ? t.accent.withValues(alpha: t.isDark ? 0.65 : 0.55)
        : (_hovered && widget.onTap != null
            ? t.accent.withValues(alpha: t.isDark ? 0.28 : 0.22)
            : t.borderHairline);

    final shadows = <BoxShadow>[
      if (!t.isDark && !widget.subtle)
        BoxShadow(
          color: KansoColors.lightTextPrimary.withValues(
            alpha: _hovered && widget.onTap != null ? 0.06 : 0.035,
          ),
          blurRadius: _hovered && widget.onTap != null ? 18 : 12,
          offset: const Offset(0, 3),
        ),
    ];

    final decoration = BoxDecoration(
      color: fill,
      borderRadius: radius,
      border: showBorder
          ? Border.all(
              color: borderColor,
              width: widget.selected ? hairline * 1.4 : hairline,
            )
          : null,
      boxShadow: shadows,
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
