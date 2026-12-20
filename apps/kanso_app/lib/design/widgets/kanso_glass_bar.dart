import 'dart:io' show Platform;
import 'dart:ui' show ImageFilter;

import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:material_ui/material_ui.dart';

import '../kanso_colors.dart';
import '../kanso_motion.dart';
import '../kanso_spacing.dart';

/// Glass material mode selectable in Settings → Appearance.
enum KansoGlassMaterialMode {
  auto,
  refractive,
  solid,
}

/// Floating glass surface container — the ONLY place allowed to use [BackdropFilter].
///
/// Never nest refractive glass inside refractive glass. Automatically falls back
/// to a high-opacity solid surface when [reduceTransparency] or [KansoGlassMaterialMode.solid]
/// is active.
class KansoGlassSurface extends StatelessWidget {
  const KansoGlassSurface({
    super.key,
    required this.child,
    this.borderRadius = KansoRadii.outer,
    this.padding = const EdgeInsets.all(KansoSpacing.s8),
    this.materialMode = KansoGlassMaterialMode.auto,
    this.reduceTransparency = false,
    this.applyComplexScrim = false,
  });

  final Widget child;
  final double borderRadius;
  final EdgeInsetsGeometry padding;
  final KansoGlassMaterialMode materialMode;
  final bool reduceTransparency;
  final bool applyComplexScrim;

  bool get _useBlur {
    if (reduceTransparency) return false;
    if (materialMode == KansoGlassMaterialMode.solid) return false;
    return true;
  }

  double get _sigma {
    if (materialMode == KansoGlassMaterialMode.refractive) return 18;
    if (!kIsWeb && Platform.isWindows) return 12;
    return 18;
  }

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final hairline = KansoRadii.hairlineWidth(context);
    final radius = BorderRadius.circular(borderRadius);
    final fill = _useBlur
        ? t.surfaceElevated.withValues(alpha: t.isDark ? 0.72 : 0.78)
        : t.surfaceElevated;

    Widget content = DecoratedBox(
      decoration: BoxDecoration(
        color: fill,
        borderRadius: radius,
        border: Border.all(
          color: t.highContrast ? t.borderHairline : t.glassRim,
          width: hairline,
        ),
        boxShadow: <BoxShadow>[
          BoxShadow(
            color: t.isDark
                ? KansoColors.darkCanvas.withValues(alpha: 0.45)
                : KansoColors.lightTextPrimary.withValues(alpha: 0.08),
            blurRadius: 24,
            offset: const Offset(0, 8),
          ),
        ],
      ),
      child: applyComplexScrim && _useBlur
          ? DecoratedBox(
              decoration: BoxDecoration(
                color: KansoColors.clearGlassScrim,
                borderRadius: radius,
              ),
              child: Padding(padding: padding, child: child),
            )
          : Padding(padding: padding, child: child),
    );

    if (_useBlur) {
      content = ClipRRect(
        borderRadius: radius,
        child: BackdropFilter(
          filter: ImageFilter.blur(sigmaX: _sigma, sigmaY: _sigma),
          child: content,
        ),
      );
    }

    return RepaintBoundary(child: content);
  }
}

/// Destination item for [KansoGlassBar].
@immutable
class KansoBarDestination {
  const KansoBarDestination({
    required this.icon,
    required this.selectedIcon,
    required this.label,
  });

  final IconData icon;
  final IconData selectedIcon;
  final String label;
}

/// iOS floating bottom pill bar with scroll-aware minimize/expand behavior.
class KansoGlassBar extends StatelessWidget {
  const KansoGlassBar({
    super.key,
    required this.destinations,
    required this.selectedIndex,
    required this.onSelected,
    this.minimized = false,
    this.materialMode = KansoGlassMaterialMode.auto,
    this.reduceTransparency = false,
    this.motionTier = KansoMotionTier.standard,
  });

  final List<KansoBarDestination> destinations;
  final int selectedIndex;
  final ValueChanged<int> onSelected;
  final bool minimized;
  final KansoGlassMaterialMode materialMode;
  final bool reduceTransparency;
  final KansoMotionTier motionTier;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final dur = KansoMotion.effectiveDuration(
      context,
      KansoMotion.durationTab,
      tier: motionTier,
    );
    final curve = KansoMotion.effectiveCurve(
      context,
      KansoMotion.curveEaseOut,
      tier: motionTier,
    );

    return AnimatedScale(
      scale: minimized ? 0.9 : 1.0,
      duration: dur,
      curve: curve,
      child: KansoGlassSurface(
        borderRadius: KansoRadii.pill,
        padding: EdgeInsets.symmetric(
          horizontal: minimized ? KansoSpacing.s8 : KansoSpacing.s8,
          vertical: minimized ? 4 : 6,
        ),
        materialMode: materialMode,
        reduceTransparency: reduceTransparency,
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: <Widget>[
            for (var i = 0; i < destinations.length; i++)
              _BarItem(
                destination: destinations[i],
                selected: i == selectedIndex,
                minimized: minimized,
                onTap: () => onSelected(i),
                accent: t.accent,
                accentSoft: t.accentSoft,
                muted: t.textSecondary,
                duration: dur,
              ),
          ],
        ),
      ),
    );
  }
}

class _BarItem extends StatelessWidget {
  const _BarItem({
    required this.destination,
    required this.selected,
    required this.minimized,
    required this.onTap,
    required this.accent,
    required this.accentSoft,
    required this.muted,
    required this.duration,
  });

  final KansoBarDestination destination;
  final bool selected;
  final bool minimized;
  final VoidCallback onTap;
  final Color accent;
  final Color accentSoft;
  final Color muted;
  final Duration duration;

  @override
  Widget build(BuildContext context) {
    return Semantics(
      selected: selected,
      button: true,
      label: destination.label,
      child: GestureDetector(
        behavior: HitTestBehavior.opaque,
        onTap: onTap,
        child: AnimatedContainer(
          duration: duration,
          curve: KansoMotion.curveEaseOut,
          constraints: const BoxConstraints(minWidth: 56, minHeight: 44),
          padding: EdgeInsets.symmetric(
            horizontal: minimized ? 10 : 14,
            vertical: minimized ? 4 : 6,
          ),
          decoration: BoxDecoration(
            color: selected ? accentSoft : KansoColors.transparent,
            borderRadius: BorderRadius.circular(KansoRadii.pill),
          ),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            mainAxisAlignment: MainAxisAlignment.center,
            children: <Widget>[
              Icon(
                selected ? destination.selectedIcon : destination.icon,
                size: 20,
                color: selected ? accent : muted,
              ),
              if (!minimized) ...<Widget>[
                const SizedBox(height: 2),
                Text(
                  destination.label,
                  maxLines: 1,
                  softWrap: false,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: 10,
                    height: 1.1,
                    fontWeight: selected ? FontWeight.w600 : FontWeight.w500,
                    color: selected ? accent : muted,
                  ),
                ),
              ],
            ],
          ),
        ),
      ),
    );
  }
}

/// Floating glass toolbar used for compact action clusters above scrolling content.
class KansoGlassToolbar extends StatelessWidget {
  const KansoGlassToolbar({
    super.key,
    required this.children,
    this.materialMode = KansoGlassMaterialMode.auto,
    this.reduceTransparency = false,
  });

  final List<Widget> children;
  final KansoGlassMaterialMode materialMode;
  final bool reduceTransparency;

  @override
  Widget build(BuildContext context) {
    return KansoGlassSurface(
      borderRadius: KansoRadii.pill,
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
      materialMode: materialMode,
      reduceTransparency: reduceTransparency,
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: children,
      ),
    );
  }
}
