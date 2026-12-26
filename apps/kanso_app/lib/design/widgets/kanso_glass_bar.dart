import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../kanso_colors.dart';
import '../kanso_motion.dart';
import '../kanso_spacing.dart';

/// Retained enum for persisted settings compatibility; Kanso now renders pure
/// solid high-craft Studio surfaces with zero liquid-glass blur everywhere.
enum KansoGlassMaterialMode {
  auto,
  refractive,
  solid,
}

/// Pure solid Studio floating dock / toolbar container (BoardUI & Awesmos style).
///
/// Zero `BackdropFilter`, zero liquid glass translucency — crisp opaque surface
/// with 1px hairline border and subtle ambient elevation shadow.
class KansoGlassSurface extends StatelessWidget {
  const KansoGlassSurface({
    super.key,
    required this.child,
    this.borderRadius = KansoRadii.outer,
    this.padding = const EdgeInsets.all(KansoSpacing.s8),
    this.materialMode = KansoGlassMaterialMode.solid,
    this.reduceTransparency = false,
    this.applyComplexScrim = false,
  });

  final Widget child;
  final double borderRadius;
  final EdgeInsetsGeometry padding;
  final KansoGlassMaterialMode materialMode;
  final bool reduceTransparency;
  final bool applyComplexScrim;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final hairline = KansoRadii.hairlineWidth(context);
    final radius = BorderRadius.circular(borderRadius);

    return RepaintBoundary(
      child: DecoratedBox(
        decoration: BoxDecoration(
          color: t.surfaceElevated,
          borderRadius: radius,
          border: Border.all(
            color: t.borderHairline,
            width: hairline,
          ),
          boxShadow: <BoxShadow>[
            BoxShadow(
              color: t.isDark
                  ? KansoColors.darkCanvas.withValues(alpha: 0.65)
                  : KansoColors.lightTextPrimary.withValues(alpha: 0.10),
              blurRadius: 20,
              offset: const Offset(0, 8),
            ),
          ],
        ),
        child: Padding(padding: padding, child: child),
      ),
    );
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

/// Mobile floating solid Studio bottom navigation dock with scroll-aware
/// minimize/expand and Bencho/OriginKit tactile spring press micro-interactions.
class KansoGlassBar extends StatelessWidget {
  const KansoGlassBar({
    super.key,
    required this.destinations,
    required this.selectedIndex,
    required this.onSelected,
    this.minimized = false,
    this.materialMode = KansoGlassMaterialMode.solid,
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
      scale: minimized ? 0.92 : 1.0,
      duration: dur,
      curve: curve,
      child: KansoGlassSurface(
        borderRadius: KansoRadii.pill,
        padding: EdgeInsets.symmetric(
          horizontal: minimized ? 6 : 8,
          vertical: minimized ? 4 : 6,
        ),
        materialMode: KansoGlassMaterialMode.solid,
        reduceTransparency: true,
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

class _BarItem extends StatefulWidget {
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
  State<_BarItem> createState() => _BarItemState();
}

class _BarItemState extends State<_BarItem> {
  bool _down = false;

  @override
  Widget build(BuildContext context) {
    final disableAnim = MediaQuery.disableAnimationsOf(context);
    return Semantics(
      selected: widget.selected,
      button: true,
      label: widget.destination.label,
      child: GestureDetector(
        behavior: HitTestBehavior.opaque,
        onTapDown: (_) => setState(() => _down = true),
        onTapCancel: () => setState(() => _down = false),
        onTapUp: (_) {
          setState(() => _down = false);
          widget.onTap();
        },
        child: AnimatedScale(
          scale: (_down && !disableAnim) ? 0.90 : 1.0,
          duration: disableAnim
              ? Duration.zero
              : const Duration(milliseconds: 110),
          curve: Curves.easeOutCubic,
          child: AnimatedContainer(
            duration: widget.duration,
            curve: KansoMotion.curveEaseOut,
            constraints: BoxConstraints(
              minWidth: widget.minimized ? 44 : 50,
              minHeight: 42,
            ),
            padding: EdgeInsets.symmetric(
              horizontal: widget.minimized ? 9 : 11,
              vertical: widget.minimized ? 4 : 6,
            ),
            decoration: BoxDecoration(
              color: widget.selected
                  ? widget.accentSoft
                  : KansoColors.transparent,
              borderRadius: BorderRadius.circular(KansoRadii.pill),
              border: widget.selected
                  ? Border.all(
                      color: widget.accent.withValues(alpha: 0.35),
                      width: KansoRadii.hairlineWidth(context),
                    )
                  : null,
            ),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              mainAxisAlignment: MainAxisAlignment.center,
              children: <Widget>[
                Icon(
                  widget.selected
                      ? widget.destination.selectedIcon
                      : widget.destination.icon,
                  size: 19,
                  color: widget.selected ? widget.accent : widget.muted,
                ),
                if (!widget.minimized) ...<Widget>[
                  const SizedBox(height: 2),
                  Text(
                    widget.destination.label,
                    maxLines: 1,
                    softWrap: false,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 10,
                      height: 1.1,
                      fontWeight:
                          widget.selected ? FontWeight.w700 : FontWeight.w500,
                      color: widget.selected ? widget.accent : widget.muted,
                    ),
                  ),
                ],
              ],
            ),
          ),
        ),
      ),
    );
  }
}

/// Floating solid toolbar used for compact action clusters above scrolling content.
class KansoGlassToolbar extends StatelessWidget {
  const KansoGlassToolbar({
    super.key,
    required this.children,
    this.materialMode = KansoGlassMaterialMode.solid,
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
      materialMode: KansoGlassMaterialMode.solid,
      reduceTransparency: true,
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: children,
      ),
    );
  }
}

/// Native iOS 26/27 Liquid Glass bottom tab bar backed by UIKit `UIGlassEffect`
/// (`UiKitView` -> `com.kanso.app/ios_liquid_glass_tab_bar`).
///
/// Used EXCLUSIVELY for the iOS bottom navigation bar; desktop sidebar and all
/// other platforms remain pure solid Studio surfaces.
class KansoIosNativeLiquidGlassBar extends StatefulWidget {
  const KansoIosNativeLiquidGlassBar({
    super.key,
    required this.selectedIndex,
    required this.onSelected,
    this.minimized = false,
  });

  final int selectedIndex;
  final ValueChanged<int> onSelected;
  final bool minimized;

  @override
  State<KansoIosNativeLiquidGlassBar> createState() =>
      _KansoIosNativeLiquidGlassBarState();
}

class _KansoIosNativeLiquidGlassBarState
    extends State<KansoIosNativeLiquidGlassBar> {
  MethodChannel? _channel;

  void _syncNative() {
    final ch = _channel;
    if (ch == null || !mounted) return;
    final t = context.kanso;
    ch.invokeMethod<void>('updateState', <String, Object>{
      'selectedIndex': widget.selectedIndex,
      'minimized': widget.minimized,
      'isDark': t.isDark,
      'accentArgb': t.accent.toARGB32(),
    });
  }

  @override
  void didUpdateWidget(covariant KansoIosNativeLiquidGlassBar oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.selectedIndex != widget.selectedIndex ||
        oldWidget.minimized != widget.minimized) {
      _syncNative();
    }
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _syncNative();
  }

  @override
  void dispose() {
    _channel?.setMethodCallHandler(null);
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    return SizedBox(
      height: 66,
      width: double.infinity,
      child: UiKitView(
        viewType: 'com.kanso.app/ios_liquid_glass_tab_bar',
        creationParams: <String, Object>{
          'selectedIndex': widget.selectedIndex,
          'minimized': widget.minimized,
          'isDark': t.isDark,
          'accentArgb': t.accent.toARGB32(),
        },
        creationParamsCodec: const StandardMessageCodec(),
        onPlatformViewCreated: (int viewId) {
          final ch = MethodChannel(
            'com.kanso.app/ios_liquid_glass_tab_bar_$viewId',
          );
          ch.setMethodCallHandler((MethodCall call) async {
            if (call.method == 'onTabSelected' && call.arguments is int) {
              widget.onSelected(call.arguments as int);
            }
          });
          _channel = ch;
        },
      ),
    );
  }
}
