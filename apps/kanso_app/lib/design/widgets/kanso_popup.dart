import 'dart:math' as math;

import 'package:material_ui/material_ui.dart';

import '../kanso_colors.dart';
import '../kanso_haptics.dart';
import '../kanso_motion.dart';
import '../kanso_spacing.dart';
import '../kanso_typography.dart';

/// Resolve global screen [Rect] for an anchor widget's [GlobalKey].
Rect? kansoAnchorRect(GlobalKey? anchorKey) {
  final ctx = anchorKey?.currentContext;
  if (ctx == null) return null;
  final box = ctx.findRenderObject() as RenderBox?;
  if (box == null || !box.hasSize) return null;
  return box.localToGlobal(Offset.zero) & box.size;
}

/// Compute the normalized `ScaleTransition` origin [Alignment] inside
/// [popupRect] pointing back toward [anchorRect.center], so the popover grows
/// organically out of the clicked control.
Alignment kansoOriginAlignment(Rect? anchorRect, Rect popupRect) {
  if (anchorRect == null || popupRect.width <= 0 || popupRect.height <= 0) {
    return Alignment.center;
  }
  final dx =
      ((anchorRect.center.dx - popupRect.left) / popupRect.width) * 2.0 - 1.0;
  final dy =
      ((anchorRect.center.dy - popupRect.top) / popupRect.height) * 2.0 - 1.0;
  return Alignment(dx.clamp(-1.0, 1.0), dy.clamp(-1.0, 1.0));
}

/// Single action item inside [showKansoPopupMenu].
///
/// Provide [children] to turn the row into a secondary submenu trigger that
/// springs out directly from this row's edge when clicked or hovered.
@immutable
class KansoPopupAction {
  const KansoPopupAction({
    required this.icon,
    required this.label,
    this.onTap,
    this.subtitle,
    this.badge,
    this.selected = false,
    this.destructive = false,
    this.dividerBefore = false,
    this.children,
  });

  final IconData icon;
  final String label;
  final String? subtitle;
  final String? badge;
  final bool selected;
  final bool destructive;
  final VoidCallback? onTap;
  final bool dividerBefore;
  final List<KansoPopupAction>? children;

  bool get hasSubmenu => children != null && children!.isNotEmpty;
}

double _estimateMenuHeight(List<KansoPopupAction> actions) {
  var h = 14.0;
  for (final a in actions) {
    if (a.dividerBefore) h += 9.0;
    h += a.subtitle != null ? 54.0 : 40.0;
  }
  return h;
}

/// Anchored floating popup menu with origin-locked spring scale + fade and
/// chained secondary submenu popovers emerging directly from the clicked row.
Future<void> showKansoPopupMenu({
  required BuildContext context,
  required List<KansoPopupAction> actions,
  GlobalKey? anchorKey,
  Rect? anchorRect,
  double width = 228.0,
  Alignment fallbackAlignment = Alignment.center,
}) {
  final resolvedAnchor = anchorRect ?? kansoAnchorRect(anchorKey);
  KansoHaptics.light();

  return showGeneralDialog<void>(
    context: context,
    barrierDismissible: true,
    barrierLabel: '关闭菜单',
    barrierColor: KansoColors.transparent,
    transitionDuration: const Duration(milliseconds: 220),
    pageBuilder: (dialogCtx, animation, _) {
      return _KansoAnchoredMenuLayer(
        actions: actions,
        anchorRect: resolvedAnchor,
        width: width,
        fallbackAlignment: fallbackAlignment,
        animation: animation,
        onDismiss: () => Navigator.of(dialogCtx).pop(),
      );
    },
    transitionBuilder: (ctx, animation, _, child) => child,
  );
}

/// Origin-anchored floating popover card for rich inspector content (memory,
/// LAN proxy commands, node probe, quick details).
Future<T?> showKansoAnchoredPopover<T>({
  required BuildContext context,
  required Widget child,
  String? title,
  GlobalKey? anchorKey,
  Rect? anchorRect,
  double width = 340.0,
  double? maxHeight,
  Alignment fallbackAlignment = Alignment.center,
}) {
  final resolvedAnchor = anchorRect ?? kansoAnchorRect(anchorKey);
  KansoHaptics.light();

  return showGeneralDialog<T>(
    context: context,
    barrierDismissible: true,
    barrierLabel: '关闭浮窗',
    barrierColor: KansoColors.clearGlassScrim.withValues(alpha: 0.28),
    transitionDuration: const Duration(milliseconds: 240),
    pageBuilder: (dialogCtx, animation, _) {
      final size = MediaQuery.sizeOf(dialogCtx);
      final effectiveWidth = math.min(width, size.width - 24.0);
      final effectiveMaxH =
          maxHeight ?? math.min(size.height * 0.78, 560.0);
      final estH = math.min(effectiveMaxH, 360.0);

      double left;
      double top;
      bool openingBelow = true;
      if (resolvedAnchor != null) {
        left = (resolvedAnchor.center.dx - effectiveWidth / 2)
            .clamp(12.0, math.max(12.0, size.width - effectiveWidth - 12.0));
        final fitsBelow =
            resolvedAnchor.bottom + 10 + estH <= size.height - 16.0;
        final fitsAbove = resolvedAnchor.top - 10 - estH >= 16.0;
        if (fitsBelow) {
          top = resolvedAnchor.bottom + 10;
          openingBelow = true;
        } else if (fitsAbove) {
          top = resolvedAnchor.top - 10 - estH;
          openingBelow = false;
        } else {
          top = (resolvedAnchor.center.dy - estH / 2)
              .clamp(16.0, math.max(16.0, size.height - estH - 16.0));
          openingBelow = true;
        }
      } else {
        left = (size.width - effectiveWidth) / 2;
        top = (size.height - estH) / 2;
      }

      final popupRect = Rect.fromLTWH(left, top, effectiveWidth, estH);
      final origin = kansoOriginAlignment(resolvedAnchor, popupRect);
      final t = dialogCtx.kanso;
      final disableAnim = MediaQuery.disableAnimationsOf(dialogCtx);
      final curved = CurvedAnimation(
        parent: animation,
        curve: const Cubic(0.16, 1.0, 0.3, 1.0),
        reverseCurve: Curves.easeIn,
      );

      final card = Material(
        type: MaterialType.transparency,
        child: ConstrainedBox(
          constraints: BoxConstraints(
            minWidth: effectiveWidth,
            maxWidth: effectiveWidth,
            maxHeight: effectiveMaxH,
          ),
          child: DecoratedBox(
            decoration: ShapeDecoration(
              color: t.surfaceElevated,
              shape: KansoShapes.squircle(
                KansoRadii.outer,
                side: BorderSide(
                  color: t.glassRim,
                  width: KansoRadii.hairlineWidth(dialogCtx),
                ),
              ),
              shadows: <BoxShadow>[
                BoxShadow(
                  color: KansoColors.clearGlassScrim.withValues(alpha: 0.44),
                  blurRadius: 34,
                  offset: const Offset(0, 14),
                ),
              ],
            ),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: <Widget>[
                if (title != null) ...<Widget>[
                  Padding(
                    padding: const EdgeInsets.fromLTRB(
                      KansoSpacing.s16,
                      KansoSpacing.s12,
                      KansoSpacing.s8,
                      KansoSpacing.s8,
                    ),
                    child: Row(
                      children: <Widget>[
                        Expanded(
                          child: Text(
                            title,
                            style: KansoTypography.titleSection(t.textPrimary)
                                .copyWith(fontSize: 15),
                          ),
                        ),
                        IconButton(
                          visualDensity: VisualDensity.compact,
                          onPressed: () => Navigator.of(dialogCtx).pop(),
                          icon: Icon(
                            Icons.close_rounded,
                            size: 18,
                            color: t.textSecondary,
                          ),
                          tooltip: '关闭',
                        ),
                      ],
                    ),
                  ),
                  Divider(
                    height: KansoRadii.hairlineWidth(dialogCtx),
                    thickness: KansoRadii.hairlineWidth(dialogCtx),
                    color: t.borderHairline,
                  ),
                ],
                Flexible(
                  child: SingleChildScrollView(
                    padding: const EdgeInsets.all(KansoSpacing.s16),
                    child: child,
                  ),
                ),
              ],
            ),
          ),
        ),
      );

      final animatedCard = disableAnim
          ? card
          : FadeTransition(
              opacity: curved,
              child: ScaleTransition(
                alignment: origin,
                scale: Tween<double>(begin: 0.78, end: 1.0).animate(curved),
                child: SlideTransition(
                  position: Tween<Offset>(
                    begin: Offset(0, openingBelow ? -0.04 : 0.04),
                    end: Offset.zero,
                  ).animate(curved),
                  child: card,
                ),
              ),
            );

      return Stack(
        children: <Widget>[
          Positioned.fill(
            child: GestureDetector(
              behavior: HitTestBehavior.translucent,
              onTap: () => Navigator.of(dialogCtx).pop(),
            ),
          ),
          if (resolvedAnchor != null)
            Positioned(
              left: left,
              top: top,
              child: animatedCard,
            )
          else
            Align(
              alignment: fallbackAlignment,
              child: animatedCard,
            ),
        ],
      );
    },
    transitionBuilder: (ctx, animation, _, child) => child,
  );
}

/// Full-height slide-over right side drawer for live inspector panels (e.g.
/// memory & kernel telemetry) without obscuring the workspace center.
Future<T?> showKansoSideDrawer<T>({
  required BuildContext context,
  required String title,
  required Widget child,
  double width = 392.0,
}) {
  KansoHaptics.light();
  return showGeneralDialog<T>(
    context: context,
    barrierDismissible: true,
    barrierLabel: '关闭侧边栏',
    barrierColor: KansoColors.clearGlassScrim.withValues(alpha: 0.30),
    transitionDuration: const Duration(milliseconds: 280),
    pageBuilder: (dialogCtx, _, _) {
      final size = MediaQuery.sizeOf(dialogCtx);
      final drawerWidth = math.min(width, math.max(300.0, size.width * 0.88));
      final t = dialogCtx.kanso;
      return Align(
        alignment: Alignment.centerRight,
        child: Material(
          type: MaterialType.transparency,
          child: Container(
            width: drawerWidth,
            height: size.height,
            decoration: BoxDecoration(
              color: t.surfaceElevated,
              border: Border(
                left: BorderSide(
                  color: t.glassRim,
                  width: KansoRadii.hairlineWidth(dialogCtx),
                ),
              ),
              boxShadow: <BoxShadow>[
                BoxShadow(
                  color: KansoColors.clearGlassScrim.withValues(alpha: 0.45),
                  blurRadius: 36,
                  offset: const Offset(-12, 0),
                ),
              ],
            ),
            child: SafeArea(
              left: false,
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: <Widget>[
                  Padding(
                    padding: const EdgeInsets.fromLTRB(
                      KansoSpacing.s20,
                      KansoSpacing.s16,
                      KansoSpacing.s12,
                      KansoSpacing.s12,
                    ),
                    child: Row(
                      children: <Widget>[
                        Expanded(
                          child: Text(
                            title,
                            style: KansoTypography.titleSection(t.textPrimary)
                                .copyWith(fontSize: 16),
                          ),
                        ),
                        IconButton(
                          visualDensity: VisualDensity.compact,
                          onPressed: () => Navigator.of(dialogCtx).pop(),
                          icon: Icon(
                            Icons.close_rounded,
                            size: 18,
                            color: t.textSecondary,
                          ),
                          tooltip: '关闭',
                        ),
                      ],
                    ),
                  ),
                  Divider(
                    height: KansoRadii.hairlineWidth(dialogCtx),
                    thickness: KansoRadii.hairlineWidth(dialogCtx),
                    color: t.borderHairline,
                  ),
                  Expanded(
                    child: SingleChildScrollView(
                      padding: const EdgeInsets.all(KansoSpacing.s20),
                      child: child,
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
      );
    },
    transitionBuilder: (ctx, animation, _, child) {
      if (MediaQuery.disableAnimationsOf(ctx)) return child;
      final curved = CurvedAnimation(
        parent: animation,
        curve: const Cubic(0.16, 1.0, 0.3, 1.0),
        reverseCurve: Curves.easeInCubic,
      );
      return SlideTransition(
        position: Tween<Offset>(
          begin: const Offset(1.0, 0.0),
          end: Offset.zero,
        ).animate(curved),
        child: FadeTransition(
          opacity: Tween<double>(begin: 0.72, end: 1.0).animate(curved),
          child: child,
        ),
      );
    },
  );
}

class _KansoAnchoredMenuLayer extends StatefulWidget {
  const _KansoAnchoredMenuLayer({
    required this.actions,
    required this.anchorRect,
    required this.width,
    required this.fallbackAlignment,
    required this.animation,
    required this.onDismiss,
  });

  final List<KansoPopupAction> actions;
  final Rect? anchorRect;
  final double width;
  final Alignment fallbackAlignment;
  final Animation<double> animation;
  final VoidCallback onDismiss;

  @override
  State<_KansoAnchoredMenuLayer> createState() =>
      _KansoAnchoredMenuLayerState();
}

class _KansoAnchoredMenuLayerState extends State<_KansoAnchoredMenuLayer>
    with SingleTickerProviderStateMixin {
  int? _openSubmenuIndex;
  Rect? _submenuAnchorRect;
  late final AnimationController _subCtrl;

  @override
  void initState() {
    super.initState();
    _subCtrl = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 190),
    );
  }

  @override
  void dispose() {
    _subCtrl.dispose();
    super.dispose();
  }

  void _openSubmenu(int index, Rect rowRect) {
    if (_openSubmenuIndex == index) {
      return;
    }
    setState(() {
      _openSubmenuIndex = index;
      _submenuAnchorRect = rowRect;
    });
    _subCtrl.forward(from: 0.0);
  }

  void _closeSubmenu() {
    if (_openSubmenuIndex == null) return;
    _subCtrl.reverse().then((_) {
      if (mounted) {
        setState(() {
          _openSubmenuIndex = null;
          _submenuAnchorRect = null;
        });
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    final size = MediaQuery.sizeOf(context);
    final disableAnim = MediaQuery.disableAnimationsOf(context);
    final menuWidth = math.min(widget.width, size.width - 24.0);
    final estHeight = _estimateMenuHeight(widget.actions);
    final anchor = widget.anchorRect;

    double? left;
    double? top;
    bool below = true;
    if (anchor != null) {
      left = (anchor.center.dx - menuWidth / 2)
          .clamp(12.0, math.max(12.0, size.width - menuWidth - 12.0));
      final fitsBelow = anchor.bottom + 8 + estHeight <= size.height - 16;
      if (fitsBelow) {
        top = anchor.bottom + 8;
        below = true;
      } else {
        top = (anchor.top - 8 - estHeight)
            .clamp(16.0, math.max(16.0, size.height - estHeight - 16));
        below = false;
      }
    }

    final popupRect = left != null && top != null
        ? Rect.fromLTWH(left, top, menuWidth, estHeight)
        : Rect.fromCenter(
            center: size.center(Offset.zero),
            width: menuWidth,
            height: estHeight,
          );
    final origin = kansoOriginAlignment(anchor, popupRect);
    final curved = CurvedAnimation(
      parent: widget.animation,
      curve: const Cubic(0.16, 1.0, 0.3, 1.0),
      reverseCurve: Curves.easeIn,
    );

    final mainCard = _KansoPopupCard(
      width: menuWidth,
      actions: widget.actions,
      activeSubmenuIndex: _openSubmenuIndex,
      onOpenSubmenu: _openSubmenu,
      onSelect: (action) {
        widget.onDismiss();
        action.onTap?.call();
      },
    );

    final animatedMain = disableAnim
        ? mainCard
        : FadeTransition(
            opacity: curved,
            child: ScaleTransition(
              alignment: origin,
              scale: Tween<double>(begin: 0.72, end: 1.0).animate(curved),
              child: SlideTransition(
                position: Tween<Offset>(
                  begin: Offset(0, below ? -0.05 : 0.05),
                  end: Offset.zero,
                ).animate(curved),
                child: mainCard,
              ),
            ),
          );

    Widget? submenuLayer;
    final subIdx = _openSubmenuIndex;
    final subAnchor = _submenuAnchorRect;
    if (subIdx != null && subAnchor != null) {
      final parentAction = widget.actions[subIdx];
      final subActions = parentAction.children ?? const <KansoPopupAction>[];
      if (subActions.isNotEmpty) {
        const subWidth = 216.0;
        final subH = _estimateMenuHeight(subActions);
        final openRight = subAnchor.right + 8 + subWidth <= size.width - 12.0;
        final subLeft = openRight
            ? subAnchor.right + 6
            : (subAnchor.left - 6 - subWidth)
                .clamp(12.0, math.max(12.0, size.width - subWidth - 12.0))
                .toDouble();
        final subTop = subAnchor.top
            .clamp(12.0, math.max(12.0, size.height - subH - 12.0))
            .toDouble();
        final subRect = Rect.fromLTWH(subLeft, subTop, subWidth, subH);
        final subOrigin = kansoOriginAlignment(subAnchor, subRect);
        final subCurved = CurvedAnimation(
          parent: _subCtrl,
          curve: const Cubic(0.16, 1.0, 0.3, 1.0),
          reverseCurve: Curves.easeIn,
        );
        final subCard = _KansoPopupCard(
          width: subWidth,
          actions: subActions,
          onSelect: (action) {
            widget.onDismiss();
            action.onTap?.call();
          },
        );
        submenuLayer = Positioned(
          left: subLeft,
          top: subTop,
          child: disableAnim
              ? subCard
              : FadeTransition(
                  opacity: subCurved,
                  child: ScaleTransition(
                    alignment: subOrigin,
                    scale:
                        Tween<double>(begin: 0.76, end: 1.0).animate(subCurved),
                    child: SlideTransition(
                      position: Tween<Offset>(
                        begin: Offset(openRight ? -0.06 : 0.06, 0),
                        end: Offset.zero,
                      ).animate(subCurved),
                      child: subCard,
                    ),
                  ),
                ),
        );
      }
    }

    return Stack(
      children: <Widget>[
        Positioned.fill(
          child: GestureDetector(
            behavior: HitTestBehavior.translucent,
            onTap: () {
              if (_openSubmenuIndex != null) {
                _closeSubmenu();
              } else {
                widget.onDismiss();
              }
            },
          ),
        ),
        if (left != null && top != null)
          Positioned(left: left, top: top, child: animatedMain)
        else
          Align(alignment: widget.fallbackAlignment, child: animatedMain),
        ?submenuLayer,
      ],
    );
  }
}

class _KansoPopupCard extends StatelessWidget {
  const _KansoPopupCard({
    required this.width,
    required this.actions,
    required this.onSelect,
    this.activeSubmenuIndex,
    this.onOpenSubmenu,
  });

  final double width;
  final List<KansoPopupAction> actions;
  final ValueChanged<KansoPopupAction> onSelect;
  final int? activeSubmenuIndex;
  final void Function(int index, Rect rowRect)? onOpenSubmenu;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    return Material(
      type: MaterialType.transparency,
      child: Container(
        width: width,
        padding: const EdgeInsets.all(6),
        decoration: ShapeDecoration(
          color: t.surfaceElevated,
          shape: KansoShapes.squircle(
            18,
            side: BorderSide(
              color: t.glassRim,
              width: KansoRadii.hairlineWidth(context),
            ),
          ),
          shadows: <BoxShadow>[
            BoxShadow(
              color: KansoColors.clearGlassScrim.withValues(alpha: 0.42),
              blurRadius: 30,
              offset: const Offset(0, 12),
            ),
          ],
        ),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            for (var i = 0; i < actions.length; i++) ...<Widget>[
              if (actions[i].dividerBefore)
                Padding(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 8,
                    vertical: 4,
                  ),
                  child: Divider(height: 1, color: t.borderHairline),
                ),
              _KansoPopupMenuRow(
                action: actions[i],
                isSubmenuActive: activeSubmenuIndex == i,
                onTap: (rowRect) {
                  final action = actions[i];
                  if (action.hasSubmenu) {
                    KansoHaptics.selection();
                    onOpenSubmenu?.call(i, rowRect);
                  } else {
                    KansoHaptics.selection();
                    onSelect(action);
                  }
                },
                onHoverSubmenu: actions[i].hasSubmenu
                    ? (rowRect) => onOpenSubmenu?.call(i, rowRect)
                    : null,
              ),
            ],
          ],
        ),
      ),
    );
  }
}

class _KansoPopupMenuRow extends StatefulWidget {
  const _KansoPopupMenuRow({
    required this.action,
    required this.isSubmenuActive,
    required this.onTap,
    this.onHoverSubmenu,
  });

  final KansoPopupAction action;
  final bool isSubmenuActive;
  final ValueChanged<Rect> onTap;
  final ValueChanged<Rect>? onHoverSubmenu;

  @override
  State<_KansoPopupMenuRow> createState() => _KansoPopupMenuRowState();
}

class _KansoPopupMenuRowState extends State<_KansoPopupMenuRow> {
  final GlobalKey _rowKey = GlobalKey();
  bool _hovered = false;
  bool _pressed = false;

  Rect _measure() {
    final rect = kansoAnchorRect(_rowKey);
    return rect ?? Rect.zero;
  }

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final a = widget.action;
    final disableAnim = MediaQuery.disableAnimationsOf(context);
    final highlighted = _hovered || widget.isSubmenuActive;
    final fg = a.destructive
        ? t.statusError
        : (a.selected ? t.accent : t.textPrimary);
    final iconColor = a.destructive
        ? t.statusError
        : (a.selected || highlighted ? t.accent : t.textSecondary);
    final bg = highlighted
        ? (a.destructive
            ? t.statusError.withValues(alpha: 0.12)
            : t.accentSoft)
        : (a.selected
            ? t.accentSoft.withValues(alpha: 0.65)
            : KansoColors.transparent);

    return MouseRegion(
      cursor: SystemMouseCursors.click,
      onEnter: (_) {
        setState(() => _hovered = true);
        if (widget.onHoverSubmenu != null) {
          widget.onHoverSubmenu!(_measure());
        }
      },
      onExit: (_) => setState(() {
        _hovered = false;
        _pressed = false;
      }),
      child: GestureDetector(
        key: _rowKey,
        behavior: HitTestBehavior.opaque,
        onTapDown: (_) => setState(() => _pressed = true),
        onTapCancel: () => setState(() => _pressed = false),
        onTapUp: (_) {
          setState(() => _pressed = false);
          widget.onTap(_measure());
        },
        child: AnimatedScale(
          scale: (_pressed && !disableAnim) ? 0.965 : 1.0,
          duration: disableAnim ? Duration.zero : KansoMotion.durationPress,
          curve: KansoMotion.curveEaseOut,
          child: AnimatedContainer(
            duration: disableAnim ? Duration.zero : KansoMotion.durationFast,
            padding: const EdgeInsets.symmetric(horizontal: 11, vertical: 9),
            decoration: BoxDecoration(
              color: bg,
              borderRadius: BorderRadius.circular(12),
            ),
            child: Row(
              children: <Widget>[
                Icon(a.icon, size: 17, color: iconColor),
                const SizedBox(width: 11),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        a.label,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: KansoTypography.bodyPrimary(fg).copyWith(
                          fontSize: 13.5,
                          fontWeight:
                              a.selected ? FontWeight.w600 : FontWeight.w500,
                        ),
                      ),
                      if (a.subtitle != null)
                        Text(
                          a.subtitle!,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: KansoTypography.bodySecondary(t.textTertiary)
                              .copyWith(fontSize: 11),
                        ),
                    ],
                  ),
                ),
                if (a.badge != null) ...<Widget>[
                  const SizedBox(width: 6),
                  Text(
                    a.badge!,
                    style: KansoTypography.codeMono(t.textTertiary)
                        .copyWith(fontSize: 11),
                  ),
                ],
                if (a.hasSubmenu) ...<Widget>[
                  const SizedBox(width: 4),
                  Icon(
                    Icons.chevron_right_rounded,
                    size: 16,
                    color: highlighted ? t.accent : t.textTertiary,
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

/// Sculpted ambient halo icon emblem for refined empty states.
class KansoEmptyHaloIcon extends StatefulWidget {
  const KansoEmptyHaloIcon({
    super.key,
    required this.icon,
    this.size = 92,
  });

  final IconData icon;
  final double size;

  @override
  State<KansoEmptyHaloIcon> createState() => _KansoEmptyHaloIconState();
}

class _KansoEmptyHaloIconState extends State<KansoEmptyHaloIcon>
    with SingleTickerProviderStateMixin {
  late final AnimationController _ctrl;

  @override
  void initState() {
    super.initState();
    _ctrl = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 3200),
    );
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    if (MediaQuery.disableAnimationsOf(context)) {
      _ctrl.stop();
    } else if (!_ctrl.isAnimating) {
      _ctrl.repeat(reverse: true);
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
    return AnimatedBuilder(
      animation: _ctrl,
      builder: (context, child) {
        final s = 0.96 + _ctrl.value * 0.08;
        return Transform.scale(scale: s, child: child);
      },
      child: SizedBox(
        width: widget.size,
        height: widget.size,
        child: Stack(
          alignment: Alignment.center,
          children: <Widget>[
            Container(
              width: widget.size,
              height: widget.size,
              decoration: BoxDecoration(
                shape: BoxShape.circle,
                color: t.accentSoft.withValues(alpha: 0.45),
                border: Border.all(
                  color: t.accent.withValues(alpha: 0.16),
                  width: 1,
                ),
              ),
            ),
            Container(
              width: widget.size * 0.66,
              height: widget.size * 0.66,
              decoration: BoxDecoration(
                borderRadius: BorderRadius.circular(widget.size * 0.20),
                color: t.accent,
                boxShadow: <BoxShadow>[
                  BoxShadow(
                    color: t.accent.withValues(alpha: 0.30),
                    blurRadius: 24,
                    offset: const Offset(0, 8),
                  ),
                ],
              ),
              child: Icon(
                widget.icon,
                size: widget.size * 0.32,
                color: t.onAccent,
              ),
            ),
          ],
        ),
      ),
    );
  }
}

/// Segmented radial tick ring gauge (`CustomPainter`) displaying a 0..1 ratio.
class KansoRadialRingGauge extends StatelessWidget {
  const KansoRadialRingGauge({
    super.key,
    required this.ratio,
    required this.label,
    this.size = 76,
  });

  final double ratio;
  final String label;
  final double size;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final clamped = ratio.clamp(0.0, 1.0);
    final disableAnim = MediaQuery.disableAnimationsOf(context);
    return TweenAnimationBuilder<double>(
      tween: Tween<double>(begin: 0.0, end: clamped),
      duration: disableAnim ? Duration.zero : const Duration(milliseconds: 520),
      curve: KansoMotion.curveEaseOut,
      builder: (context, animatedRatio, _) {
        final pct = (animatedRatio * 100).round();
        return SizedBox(
          width: size,
          height: size,
          child: Stack(
            alignment: Alignment.center,
            children: <Widget>[
              CustomPaint(
                size: Size.square(size),
                painter: _TickRingPainter(
                  ratio: animatedRatio,
                  activeColor: t.accent,
                  trackColor: t.borderHairline,
                ),
              ),
              Column(
                mainAxisSize: MainAxisSize.min,
                children: <Widget>[
                  Text(
                    '$pct%',
                    style: KansoTypography.codeMono(t.textPrimary).copyWith(
                      fontSize: 15,
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                  Text(
                    label,
                    style: KansoTypography.bodySecondary(t.textTertiary)
                        .copyWith(fontSize: 10),
                  ),
                ],
              ),
            ],
          ),
        );
      },
    );
  }
}

class _TickRingPainter extends CustomPainter {
  const _TickRingPainter({
    required this.ratio,
    required this.activeColor,
    required this.trackColor,
  });

  final double ratio;
  final Color activeColor;
  final Color trackColor;

  @override
  void paint(Canvas canvas, Size size) {
    const ticks = 40;
    final cx = size.width / 2;
    final cy = size.height / 2;
    final outerR = size.width / 2 - 2;
    final innerR = outerR - 7;
    final activeTicks = (ticks * ratio).round();
    final paint = Paint()
      ..strokeWidth = 2.0
      ..strokeCap = StrokeCap.round;

    for (var i = 0; i < ticks; i++) {
      final angle = -math.pi / 2 + (i / ticks) * math.pi * 2;
      paint.color = i < activeTicks ? activeColor : trackColor;
      canvas.drawLine(
        Offset(cx + math.cos(angle) * innerR, cy + math.sin(angle) * innerR),
        Offset(cx + math.cos(angle) * outerR, cy + math.sin(angle) * outerR),
        paint,
      );
    }
  }

  @override
  bool shouldRepaint(covariant _TickRingPainter oldDelegate) =>
      oldDelegate.ratio != ratio ||
      oldDelegate.activeColor != activeColor ||
      oldDelegate.trackColor != trackColor;
}

/// Interactive card wrapper applying crisp press-scale (`0.985`) spring feel.
class KansoAnimatedPress extends StatefulWidget {
  const KansoAnimatedPress({
    super.key,
    required this.child,
    this.onTap,
  });

  final Widget child;
  final VoidCallback? onTap;

  @override
  State<KansoAnimatedPress> createState() => _KansoAnimatedPressState();
}

class _KansoAnimatedPressState extends State<KansoAnimatedPress> {
  bool _down = false;
  bool _hovered = false;

  @override
  Widget build(BuildContext context) {
    final disableAnim = MediaQuery.disableAnimationsOf(context);
    final interactive = widget.onTap != null;
    final targetScale = !interactive || disableAnim
        ? 1.0
        : (_down ? 0.962 : (_hovered ? 1.008 : 1.0));
    final dur = disableAnim
        ? Duration.zero
        : (_down
            ? KansoMotion.durationPress
            : const Duration(milliseconds: 220));
    final curve = _down ? KansoMotion.curveEaseOut : Curves.easeOutBack;

    return MouseRegion(
      cursor: interactive ? SystemMouseCursors.click : MouseCursor.defer,
      onEnter: interactive ? (_) => setState(() => _hovered = true) : null,
      onExit: interactive
          ? (_) => setState(() {
                _hovered = false;
                _down = false;
              })
          : null,
      child: GestureDetector(
        behavior: HitTestBehavior.translucent,
        onTapDown: interactive ? (_) => setState(() => _down = true) : null,
        onTapCancel: interactive ? () => setState(() => _down = false) : null,
        onTapUp: interactive ? (_) => setState(() => _down = false) : null,
        onTap: widget.onTap == null
            ? null
            : () {
                KansoHaptics.light();
                widget.onTap?.call();
              },
        child: AnimatedScale(
          scale: targetScale,
          duration: dur,
          curve: curve,
          child: widget.child,
        ),
      ),
    );
  }
}

/// Bespoke architectural spring toggle switch (`38×22`) with tactile thumb
/// stretch on press and `Curves.easeOutBack` slide.
class KansoToggleSwitch extends StatefulWidget {
  const KansoToggleSwitch({
    super.key,
    required this.value,
    required this.onChanged,
  });

  final bool value;
  final ValueChanged<bool>? onChanged;

  @override
  State<KansoToggleSwitch> createState() => _KansoToggleSwitchState();
}

class _KansoToggleSwitchState extends State<KansoToggleSwitch> {
  bool _pressed = false;
  bool _hovered = false;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final disableAnim = MediaQuery.disableAnimationsOf(context);
    final enabled = widget.onChanged != null;
    final dur = disableAnim ? Duration.zero : const Duration(milliseconds: 200);
    final thumbWidth = _pressed && !disableAnim ? 22.0 : 18.0;

    return Semantics(
      toggled: widget.value,
      enabled: enabled,
      button: true,
      child: MouseRegion(
        cursor: enabled ? SystemMouseCursors.click : MouseCursor.defer,
        onEnter: enabled ? (_) => setState(() => _hovered = true) : null,
        onExit: enabled
            ? (_) => setState(() {
                  _hovered = false;
                  _pressed = false;
                })
            : null,
        child: GestureDetector(
          behavior: HitTestBehavior.opaque,
          onTapDown: enabled ? (_) => setState(() => _pressed = true) : null,
          onTapCancel: enabled ? () => setState(() => _pressed = false) : null,
          onTapUp: enabled
              ? (_) {
                  setState(() => _pressed = false);
                  KansoHaptics.selection();
                  widget.onChanged?.call(!widget.value);
                }
              : null,
          child: AnimatedOpacity(
            duration: dur,
            opacity: enabled ? 1.0 : 0.45,
            child: AnimatedContainer(
              duration: dur,
              curve: KansoMotion.curveEaseOut,
              width: 44,
              height: 24,
              padding: const EdgeInsets.all(3),
              decoration: BoxDecoration(
                color: widget.value
                    ? t.accent
                    : (_hovered ? t.surfaceElevated : t.surfaceSubtle),
                borderRadius: BorderRadius.circular(KansoRadii.pill),
                border: Border.all(
                  color: widget.value
                      ? t.accent.withValues(alpha: 0.6)
                      : (_hovered ? t.glassRim : t.borderHairline),
                  width: 0.8,
                ),
                boxShadow: widget.value
                    ? <BoxShadow>[
                        BoxShadow(
                          color: t.accent.withValues(alpha: _hovered ? 0.38 : 0.24),
                          blurRadius: _hovered ? 12 : 8,
                          offset: const Offset(0, 2),
                        ),
                      ]
                    : null,
              ),
              child: AnimatedAlign(
                duration: dur,
                curve: disableAnim ? Curves.linear : Curves.easeOutBack,
                alignment: widget.value
                    ? Alignment.centerRight
                    : Alignment.centerLeft,
                child: AnimatedContainer(
                  duration: disableAnim
                      ? Duration.zero
                      : KansoMotion.durationPress,
                  width: thumbWidth,
                  height: 18,
                  decoration: BoxDecoration(
                    color: widget.value ? t.onAccent : t.textSecondary,
                    borderRadius: BorderRadius.circular(KansoRadii.pill),
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}

/// Sleek `28px` architectural filter / sort pill replacing stock Material chips.
class KansoFilterPill extends StatefulWidget {
  const KansoFilterPill({
    super.key,
    required this.label,
    required this.selected,
    required this.onTap,
    this.icon,
    this.count,
  });

  final String label;
  final bool selected;
  final VoidCallback onTap;
  final IconData? icon;
  final int? count;

  @override
  State<KansoFilterPill> createState() => _KansoFilterPillState();
}

class _KansoFilterPillState extends State<KansoFilterPill> {
  bool _hovered = false;
  bool _down = false;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final disableAnim = MediaQuery.disableAnimationsOf(context);
    return MouseRegion(
      cursor: SystemMouseCursors.click,
      onEnter: (_) => setState(() => _hovered = true),
      onExit: (_) => setState(() {
        _hovered = false;
        _down = false;
      }),
      child: GestureDetector(
        behavior: HitTestBehavior.opaque,
        onTapDown: (_) => setState(() => _down = true),
        onTapCancel: () => setState(() => _down = false),
        onTapUp: (_) {
          setState(() => _down = false);
          KansoHaptics.selection();
          widget.onTap();
        },
        child: AnimatedScale(
          scale: (_down && !disableAnim) ? 0.94 : 1.0,
          duration: disableAnim
              ? Duration.zero
              : (_down
                  ? KansoMotion.durationPress
                  : const Duration(milliseconds: 180)),
          curve: _down ? KansoMotion.curveEaseOut : Curves.easeOutBack,
          child: AnimatedContainer(
            duration: disableAnim ? Duration.zero : KansoMotion.durationFast,
            height: 30,
            padding: const EdgeInsets.symmetric(horizontal: 13),
            decoration: BoxDecoration(
              color: widget.selected
                  ? t.accent
                  : (_hovered ? t.surfaceElevated : t.surfaceSubtle),
              borderRadius: BorderRadius.circular(KansoRadii.pill),
            ),
            child: Row(
              mainAxisSize: MainAxisSize.min,
              children: <Widget>[
                if (widget.icon != null) ...<Widget>[
                  Icon(
                    widget.icon,
                    size: 13,
                    color: widget.selected ? t.onAccent : t.textSecondary,
                  ),
                  const SizedBox(width: 5),
                ],
                if (widget.count != null) ...<Widget>[
                  Text(
                    '${widget.count}',
                    style: KansoTypography.codeMono(
                      widget.selected ? t.onAccent : t.textPrimary,
                    ).copyWith(fontSize: 12, fontWeight: FontWeight.w700),
                  ),
                  const SizedBox(width: 5),
                ],
                Text(
                  widget.label,
                  style: KansoTypography.bodySecondary(
                    widget.selected ? t.onAccent : t.textSecondary,
                  ).copyWith(
                    fontSize: 12.5,
                    fontWeight:
                        widget.selected ? FontWeight.w600 : FontWeight.w500,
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

/// Precision desktop action button (`primary` / `secondary` / `danger`) with
/// spring press scale, hover feedback, and inline loading spinner.
class KansoActionButton extends StatefulWidget {
  const KansoActionButton({
    super.key,
    required this.label,
    required this.onPressed,
    this.icon,
    this.primary = false,
    this.destructive = false,
    this.loading = false,
    this.height = 34,
  });

  final String label;
  final VoidCallback? onPressed;
  final IconData? icon;
  final bool primary;
  final bool destructive;
  final bool loading;
  final double height;

  @override
  State<KansoActionButton> createState() => _KansoActionButtonState();
}

class _KansoActionButtonState extends State<KansoActionButton> {
  bool _hovered = false;
  bool _down = false;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final disableAnim = MediaQuery.disableAnimationsOf(context);
    final enabled = widget.onPressed != null && !widget.loading;
    final hairline = KansoRadii.hairlineWidth(context);

    final (bg, fg, border) = () {
      if (widget.destructive) {
        return (
          _hovered ? t.statusError.withValues(alpha: 0.90) : t.statusError,
          KansoColors.onAccentLight,
          t.statusError,
        );
      }
      if (widget.primary) {
        return (
          _hovered ? t.accent.withValues(alpha: 0.90) : t.accent,
          t.onAccent,
          t.accent,
        );
      }
      return (
        _hovered ? t.surfaceElevated : t.surfaceSubtle,
        t.textPrimary,
        KansoColors.transparent,
      );
    }();

    return MouseRegion(
      cursor: enabled ? SystemMouseCursors.click : MouseCursor.defer,
      onEnter: enabled ? (_) => setState(() => _hovered = true) : null,
      onExit: enabled
          ? (_) => setState(() {
                _hovered = false;
                _down = false;
              })
          : null,
      child: GestureDetector(
        behavior: HitTestBehavior.opaque,
        onTapDown: enabled ? (_) => setState(() => _down = true) : null,
        onTapCancel: enabled ? () => setState(() => _down = false) : null,
        onTapUp: enabled
            ? (_) {
                setState(() => _down = false);
                KansoHaptics.light();
                widget.onPressed?.call();
              }
            : null,
        child: AnimatedOpacity(
          duration: KansoMotion.durationFast,
          opacity: enabled || widget.loading ? 1.0 : 0.45,
          child: AnimatedScale(
            scale: (_down && !disableAnim) ? 0.955 : 1.0,
            duration: disableAnim
                ? Duration.zero
                : (_down
                    ? KansoMotion.durationPress
                    : const Duration(milliseconds: 190)),
            curve: _down ? KansoMotion.curveEaseOut : Curves.easeOutBack,
            child: AnimatedContainer(
              duration: disableAnim ? Duration.zero : KansoMotion.durationFast,
              height: widget.height,
              padding: const EdgeInsets.symmetric(horizontal: 15),
              decoration: BoxDecoration(
                color: bg,
                borderRadius: BorderRadius.circular(KansoRadii.pill),
                border: Border.all(color: border, width: hairline),
              ),
              child: Row(
                mainAxisSize: MainAxisSize.min,
                mainAxisAlignment: MainAxisAlignment.center,
                children: <Widget>[
                  if (widget.loading) ...<Widget>[
                    SizedBox(
                      width: 13,
                      height: 13,
                      child: CircularProgressIndicator(
                        strokeWidth: 1.8,
                        color: fg,
                      ),
                    ),
                    const SizedBox(width: 6),
                  ] else if (widget.icon != null) ...<Widget>[
                    Icon(widget.icon, size: 15, color: fg),
                    const SizedBox(width: 5),
                  ],
                  Text(
                    widget.label,
                    style: KansoTypography.bodySecondary(fg).copyWith(
                      fontSize: 12.5,
                      fontWeight:
                          widget.primary ? FontWeight.w600 : FontWeight.w500,
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}

/// Swiss-instrument split numeric readout: oversized bold tabular number +
/// baseline-aligned muted unit (e.g. `188.8` + ` MiB`, `0` + ` B/s`).
class KansoSplitMetric extends StatelessWidget {
  const KansoSplitMetric({
    super.key,
    required this.formatted,
    this.valueSize = 28,
    this.unitSize = 13,
    this.valueColor,
  });

  final String formatted;
  final double valueSize;
  final double unitSize;
  final Color? valueColor;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final trimmed = formatted.trim();
    if (trimmed.isEmpty || trimmed == '—') {
      return Text(
        '—',
        style: KansoTypography.metricHero(valueColor ?? t.textPrimary)
            .copyWith(fontSize: valueSize),
      );
    }
    final spaceIdx = trimmed.indexOf(' ');
    final numPart = spaceIdx > 0 ? trimmed.substring(0, spaceIdx) : trimmed;
    final unitPart = spaceIdx > 0 ? trimmed.substring(spaceIdx + 1) : '';

    final rich = RichText(
      key: ValueKey<String>(trimmed),
      maxLines: 1,
      overflow: TextOverflow.ellipsis,
      text: TextSpan(
        children: <InlineSpan>[
          TextSpan(
            text: numPart,
            style: KansoTypography.metricHero(valueColor ?? t.textPrimary)
                .copyWith(
              fontSize: valueSize,
              fontWeight: FontWeight.w700,
              letterSpacing: -0.6,
            ),
          ),
          if (unitPart.isNotEmpty)
            TextSpan(
              text: ' $unitPart',
              style: KansoTypography.bodySecondary(t.textSecondary).copyWith(
                fontSize: unitSize,
                fontWeight: FontWeight.w600,
              ),
            ),
        ],
      ),
    );

    if (MediaQuery.disableAnimationsOf(context)) return rich;

    return AnimatedSwitcher(
      duration: const Duration(milliseconds: 180),
      switchInCurve: KansoMotion.curveEaseOut,
      switchOutCurve: Curves.easeIn,
      layoutBuilder: (currentChild, previousChildren) => Stack(
        alignment: Alignment.centerLeft,
        children: <Widget>[
          ...previousChildren,
          ?currentChild,
        ],
      ),
      transitionBuilder: (child, animation) => FadeTransition(
        opacity: animation,
        child: SlideTransition(
          position: Tween<Offset>(
            begin: const Offset(0, 0.14),
            end: Offset.zero,
          ).animate(animation),
          child: child,
        ),
      ),
      child: rich,
    );
  }
}
