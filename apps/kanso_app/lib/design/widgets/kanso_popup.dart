import 'dart:math' as math;

import 'package:material_ui/material_ui.dart';

import '../kanso_colors.dart';
import '../kanso_haptics.dart';
import '../kanso_motion.dart';
import '../kanso_spacing.dart';
import '../kanso_typography.dart';

/// Single action item inside [showKansoPopupMenu].
@immutable
class KansoPopupAction {
  const KansoPopupAction({
    required this.icon,
    required this.label,
    required this.onTap,
    this.subtitle,
    this.dividerBefore = false,
  });

  final IconData icon;
  final String label;
  final String? subtitle;
  final VoidCallback onTap;
  final bool dividerBefore;
}

/// Anchored floating popup menu with silky spring scale + fade + upward slide.
Future<void> showKansoPopupMenu({
  required BuildContext context,
  required List<KansoPopupAction> actions,
  GlobalKey? anchorKey,
  Alignment fallbackAlignment = Alignment.center,
}) {
  Rect? anchorRect;
  final ctx = anchorKey?.currentContext;
  if (ctx != null) {
    final box = ctx.findRenderObject() as RenderBox?;
    if (box != null && box.hasSize) {
      final offset = box.localToGlobal(Offset.zero);
      anchorRect = offset & box.size;
    }
  }

  KansoHaptics.light();

  return showGeneralDialog<void>(
    context: context,
    barrierDismissible: true,
    barrierLabel: '关闭菜单',
    barrierColor: KansoColors.transparent,
    transitionDuration: const Duration(milliseconds: 220),
    pageBuilder: (dialogCtx, _, _) {
      final size = MediaQuery.sizeOf(dialogCtx);
      const menuWidth = 216.0;
      double? left;
      double? top;
      if (anchorRect != null) {
        left = (anchorRect.center.dx - menuWidth / 2)
            .clamp(12.0, math.max(12.0, size.width - menuWidth - 12.0));
        final estHeight = actions.length * 46.0 + 18.0;
        final fitsBelow = anchorRect.bottom + 10 + estHeight <= size.height - 16;
        top = fitsBelow
            ? anchorRect.bottom + 10
            : (anchorRect.top - 10 - estHeight).clamp(16.0, size.height);
      }

      final menuBody = _KansoPopupCard(
        width: menuWidth,
        actions: actions,
        onSelect: (action) {
          Navigator.of(dialogCtx).pop();
          action.onTap();
        },
      );

      if (left != null && top != null) {
        return Stack(
          children: <Widget>[
            Positioned(
              left: left,
              top: top,
              child: menuBody,
            ),
          ],
        );
      }

      return Align(
        alignment: fallbackAlignment,
        child: menuBody,
      );
    },
    transitionBuilder: (ctx, animation, _, child) {
      if (MediaQuery.disableAnimationsOf(ctx)) return child;
      final curved = CurvedAnimation(
        parent: animation,
        curve: const Cubic(0.18, 1.0, 0.28, 1.0),
        reverseCurve: Curves.easeIn,
      );
      return FadeTransition(
        opacity: curved,
        child: ScaleTransition(
          scale: Tween<double>(begin: 0.90, end: 1.0).animate(curved),
          child: SlideTransition(
            position: Tween<Offset>(
              begin: const Offset(0, 0.04),
              end: Offset.zero,
            ).animate(curved),
            child: child,
          ),
        ),
      );
    },
  );
}

class _KansoPopupCard extends StatelessWidget {
  const _KansoPopupCard({
    required this.width,
    required this.actions,
    required this.onSelect,
  });

  final double width;
  final List<KansoPopupAction> actions;
  final ValueChanged<KansoPopupAction> onSelect;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    return Material(
      type: MaterialType.transparency,
      child: Container(
        width: width,
        padding: const EdgeInsets.all(6),
        decoration: BoxDecoration(
          color: t.surfaceElevated,
          borderRadius: BorderRadius.circular(18),
          border: Border.all(
            color: t.glassRim,
            width: KansoRadii.hairlineWidth(context),
          ),
          boxShadow: <BoxShadow>[
            BoxShadow(
              color: KansoColors.clearGlassScrim.withValues(alpha: 0.36),
              blurRadius: 28,
              offset: const Offset(0, 12),
            ),
          ],
        ),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            for (final action in actions) ...<Widget>[
              if (action.dividerBefore)
                Padding(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 8,
                    vertical: 4,
                  ),
                  child: Divider(height: 1, color: t.borderHairline),
                ),
              InkWell(
                borderRadius: BorderRadius.circular(12),
                hoverColor: t.accentSoft,
                onTap: () {
                  KansoHaptics.selection();
                  onSelect(action);
                },
                child: Padding(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 12,
                    vertical: 10,
                  ),
                  child: Row(
                    children: <Widget>[
                      Icon(action.icon, size: 17, color: t.textSecondary),
                      const SizedBox(width: 11),
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: <Widget>[
                            Text(
                              action.label,
                              style: KansoTypography.bodyPrimary(t.textPrimary)
                                  .copyWith(
                                fontSize: 13.5,
                                fontWeight: FontWeight.w500,
                              ),
                            ),
                            if (action.subtitle != null)
                              Text(
                                action.subtitle!,
                                style: KansoTypography.bodySecondary(
                                  t.textTertiary,
                                ).copyWith(fontSize: 11),
                              ),
                          ],
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            ],
          ],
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

    return RichText(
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
  }
}
