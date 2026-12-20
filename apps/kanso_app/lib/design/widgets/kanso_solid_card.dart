import 'package:material_ui/material_ui.dart';

import '../kanso_colors.dart';
import '../kanso_spacing.dart';

/// Solid content-layer card (`GlassSurfaceStyle.solid` philosophy).
///
/// Content cards must never use refractive blur; they stay crisp, high-contrast,
/// and concentrically rounded (`R_outer = R_inner + padding`).
class KansoSolidCard extends StatelessWidget {
  const KansoSolidCard({
    super.key,
    required this.child,
    this.padding = const EdgeInsets.all(KansoSpacing.s16),
    this.borderRadius = KansoRadii.card,
    this.onTap,
    this.subtle = false,
    this.bordered = true,
  });

  final Widget child;
  final EdgeInsetsGeometry padding;
  final double borderRadius;
  final VoidCallback? onTap;
  final bool subtle;
  final bool bordered;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final hairline = KansoRadii.hairlineWidth(context);
    final radius = BorderRadius.circular(borderRadius);

    final decoration = BoxDecoration(
      color: subtle ? t.surfaceSubtle : t.surface,
      borderRadius: radius,
      border: bordered
          ? Border.all(color: t.borderHairline, width: hairline)
          : null,
    );

    if (onTap == null) {
      return DecoratedBox(
        decoration: decoration,
        child: Padding(padding: padding, child: child),
      );
    }

    return Material(
      color: KansoColors.transparent,
      borderRadius: radius,
      child: InkWell(
        onTap: onTap,
        borderRadius: radius,
        hoverColor: t.surfaceSubtle.withValues(alpha: 0.65),
        child: Ink(
          decoration: decoration,
          child: Padding(padding: padding, child: child),
        ),
      ),
    );
  }
}
