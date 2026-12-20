import 'package:material_ui/material_ui.dart';

import '../kanso_colors.dart';
import '../kanso_haptics.dart';
import '../kanso_motion.dart';
import '../kanso_spacing.dart';
import '../kanso_typography.dart';

/// Item descriptor for [KansoSegmentedPill].
@immutable
class KansoSegmentItem<T> {
  const KansoSegmentItem({
    required this.value,
    required this.label,
    this.icon,
  });

  final T value;
  final String label;
  final IconData? icon;
}

/// Equal-width pill segmented control immune to horizontal truncation (`#633`).
///
/// Renders a crisp sliding capsule with concentric inner radius and honors
/// [KansoMotionTier] / `disableAnimationsOf`.
class KansoSegmentedPill<T> extends StatelessWidget {
  const KansoSegmentedPill({
    super.key,
    required this.items,
    required this.selected,
    required this.onChanged,
    this.motionTier = KansoMotionTier.standard,
    this.height = 36,
    this.expand = true,
  });

  final List<KansoSegmentItem<T>> items;
  final T selected;
  final ValueChanged<T> onChanged;
  final KansoMotionTier motionTier;
  final double height;
  final bool expand;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final dur = KansoMotion.effectiveDuration(
      context,
      KansoMotion.durationFast,
      tier: motionTier,
    );
    final curve = KansoMotion.effectiveCurve(
      context,
      Curves.easeOutBack,
      tier: motionTier,
    );
    final selectedIdx =
        items.indexWhere((e) => e.value == selected).clamp(0, items.length - 1);
    const pad = 3.0;
    final innerRadius = KansoRadii.pill;

    final track = Container(
      height: height,
      padding: const EdgeInsets.all(pad),
      decoration: BoxDecoration(
        color: t.surfaceSubtle,
        borderRadius: BorderRadius.circular(KansoRadii.pill),
        border: Border.all(
          color: t.borderHairline,
          width: KansoRadii.hairlineWidth(context),
        ),
      ),
      child: LayoutBuilder(
        builder: (context, constraints) {
          final slotWidth = expand && items.isNotEmpty
              ? constraints.maxWidth / items.length
              : null;
          return Stack(
            children: <Widget>[
              if (slotWidth != null)
                AnimatedPositioned(
                  duration: dur,
                  curve: curve,
                  left: slotWidth * selectedIdx,
                  top: 0,
                  bottom: 0,
                  width: slotWidth,
                  child: DecoratedBox(
                    decoration: BoxDecoration(
                      color: t.surfaceElevated,
                      borderRadius: BorderRadius.circular(innerRadius),
                      border: Border.all(
                        color: t.glassRim,
                        width: KansoRadii.hairlineWidth(context),
                      ),
                      boxShadow: <BoxShadow>[
                        BoxShadow(
                          color: KansoColors.clearGlassScrim.withValues(alpha: 0.14),
                          blurRadius: 8,
                          offset: const Offset(0, 2),
                        ),
                      ],
                    ),
                  ),
                ),
              Row(
                mainAxisSize: expand ? MainAxisSize.max : MainAxisSize.min,
                children: <Widget>[
                  for (final item in items)
                    if (expand)
                      Expanded(
                        child: _SegmentButton<T>(
                          item: item,
                          isSelected: item.value == selected,
                          useOwnPill: slotWidth == null,
                          onTap: () {
                            if (item.value != selected) {
                              KansoHaptics.selection();
                              onChanged(item.value);
                            }
                          },
                          duration: dur,
                        ),
                      )
                    else
                      _SegmentButton<T>(
                        item: item,
                        isSelected: item.value == selected,
                        useOwnPill: true,
                        onTap: () {
                          if (item.value != selected) {
                            KansoHaptics.selection();
                            onChanged(item.value);
                          }
                        },
                        duration: dur,
                      ),
                ],
              ),
            ],
          );
        },
      ),
    );

    return track;
  }
}

class _SegmentButton<T> extends StatefulWidget {
  const _SegmentButton({
    required this.item,
    required this.isSelected,
    required this.useOwnPill,
    required this.onTap,
    required this.duration,
  });

  final KansoSegmentItem<T> item;
  final bool isSelected;
  final bool useOwnPill;
  final VoidCallback onTap;
  final Duration duration;

  @override
  State<_SegmentButton<T>> createState() => _SegmentButtonState<T>();
}

class _SegmentButtonState<T> extends State<_SegmentButton<T>> {
  bool _down = false;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final disableAnim = MediaQuery.disableAnimationsOf(context);
    return Semantics(
      selected: widget.isSelected,
      button: true,
      label: widget.item.label,
      child: MouseRegion(
        cursor: SystemMouseCursors.click,
        child: GestureDetector(
          behavior: HitTestBehavior.opaque,
          onTapDown: (_) => setState(() => _down = true),
          onTapCancel: () => setState(() => _down = false),
          onTapUp: (_) => setState(() => _down = false),
          onTap: widget.onTap,
          child: AnimatedScale(
            scale: (_down && !disableAnim) ? 0.93 : 1.0,
            duration: disableAnim ? Duration.zero : KansoMotion.durationPress,
            curve: KansoMotion.curveEaseOut,
            child: AnimatedContainer(
              duration: widget.duration,
              padding: const EdgeInsets.symmetric(horizontal: 10),
              alignment: Alignment.center,
              decoration: widget.useOwnPill && widget.isSelected
                  ? BoxDecoration(
                      color: t.surface,
                      borderRadius: BorderRadius.circular(KansoRadii.pill),
                    )
                  : null,
              child: Row(
                mainAxisSize: MainAxisSize.min,
                mainAxisAlignment: MainAxisAlignment.center,
                children: <Widget>[
                  if (widget.item.icon != null) ...<Widget>[
                    Icon(
                      widget.item.icon,
                      size: 14,
                      color: widget.isSelected ? t.textPrimary : t.textSecondary,
                    ),
                    const SizedBox(width: 4),
                  ],
                  Flexible(
                    child: Text(
                      widget.item.label,
                      maxLines: 1,
                      softWrap: false,
                      overflow: TextOverflow.ellipsis,
                      style: KansoTypography.bodySecondary(
                        widget.isSelected ? t.textPrimary : t.textSecondary,
                      ).copyWith(
                        fontWeight:
                            widget.isSelected ? FontWeight.w600 : FontWeight.w500,
                        fontSize: 13,
                      ),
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
