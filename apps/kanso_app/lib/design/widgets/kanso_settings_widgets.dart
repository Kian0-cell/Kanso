import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../kanso_colors.dart';
import '../kanso_haptics.dart';
import '../kanso_motion.dart';
import '../kanso_spacing.dart';
import '../kanso_typography.dart';
import 'kanso_indicators.dart';
import 'kanso_popup.dart';
import 'kanso_solid_card.dart';

/// Effect scope badge rendered beside settings items (ARCHITECTURE.md §10.3).
enum KansoSettingEffect {
  instant,
  hotReload,
  reconnect,
}

/// Grouped solid settings section container.
class KansoSettingsGroup extends StatelessWidget {
  const KansoSettingsGroup({
    super.key,
    required this.title,
    this.footer,
    required this.children,
  });

  final String title;
  final String? footer;
  final List<Widget> children;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final hairline = KansoRadii.hairlineWidth(context);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Padding(
          padding: const EdgeInsets.only(
            left: KansoSpacing.s4,
            bottom: KansoSpacing.s8,
          ),
          child: Text(
            title,
            style: KansoTypography.labelOverline(t.textTertiary),
          ),
        ),
        KansoSolidCard(
          padding: EdgeInsets.zero,
          child: Column(
            children: <Widget>[
              for (var i = 0; i < children.length; i++) ...<Widget>[
                children[i],
                if (i + 1 < children.length)
                  Divider(
                    height: hairline,
                    thickness: hairline,
                    indent: KansoSpacing.s16,
                    color: t.borderHairline,
                  ),
              ],
            ],
          ),
        ),
        if (footer != null)
          Padding(
            padding: const EdgeInsets.only(
              left: KansoSpacing.s8,
              top: KansoSpacing.s8,
            ),
            child: Text(
              footer!,
              style: KansoTypography.bodySecondary(t.textTertiary),
            ),
          ),
      ],
    );
  }
}

/// Single settings row displaying optional effect badge (`热重载` / `需重连`)
/// with tactile desktop hover + subtle press scale when clickable.
class KansoSettingsRow extends StatefulWidget {
  const KansoSettingsRow({
    super.key,
    required this.title,
    this.subtitle,
    this.leading,
    this.trailing,
    this.effect = KansoSettingEffect.instant,
    this.onTap,
  });

  final String title;
  final String? subtitle;
  final Widget? leading;
  final Widget? trailing;
  final KansoSettingEffect effect;
  final VoidCallback? onTap;

  @override
  State<KansoSettingsRow> createState() => _KansoSettingsRowState();
}

class _KansoSettingsRowState extends State<KansoSettingsRow> {
  bool _hovered = false;
  bool _down = false;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final minH = KansoSpacing.primaryControlHeight + 12;
    final interactive = widget.onTap != null;
    final disableAnim = MediaQuery.disableAnimationsOf(context);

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
        behavior: HitTestBehavior.opaque,
        onTapDown: interactive ? (_) => setState(() => _down = true) : null,
        onTapCancel: interactive ? () => setState(() => _down = false) : null,
        onTapUp: interactive
            ? (_) {
                setState(() => _down = false);
                KansoHaptics.light();
                widget.onTap?.call();
              }
            : null,
        child: AnimatedContainer(
          duration: disableAnim ? Duration.zero : KansoMotion.durationFast,
          color: interactive && _hovered
              ? t.surfaceSubtle.withValues(alpha: 0.55)
              : KansoColors.transparent,
          constraints: BoxConstraints(minHeight: minH),
          padding: const EdgeInsets.symmetric(
            horizontal: KansoSpacing.s16,
            vertical: KansoSpacing.s12,
          ),
          child: AnimatedScale(
            scale: (_down && !disableAnim) ? 0.992 : 1.0,
            duration: disableAnim ? Duration.zero : KansoMotion.durationPress,
            child: Row(
              children: <Widget>[
                if (widget.leading != null) ...<Widget>[
                  widget.leading!,
                  const SizedBox(width: KansoSpacing.s12),
                ],
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    mainAxisSize: MainAxisSize.min,
                    children: <Widget>[
                      Row(
                        children: <Widget>[
                          Flexible(
                            child: Text(
                              widget.title,
                              style: KansoTypography.bodyPrimary(t.textPrimary)
                                  .copyWith(
                                fontSize: 13.5,
                                fontWeight: FontWeight.w500,
                              ),
                            ),
                          ),
                          if (widget.effect != KansoSettingEffect.instant) ...<Widget>[
                            const SizedBox(width: KansoSpacing.s8),
                            KansoRuleChip(
                              label: widget.effect == KansoSettingEffect.hotReload
                                  ? '热重载'
                                  : '需重连',
                              tone: widget.effect == KansoSettingEffect.hotReload
                                  ? KansoStatusKind.good
                                  : KansoStatusKind.warn,
                            ),
                          ],
                        ],
                      ),
                      if (widget.subtitle != null) ...<Widget>[
                        const SizedBox(height: 2),
                        Text(
                          widget.subtitle!,
                          style: KansoTypography.bodySecondary(t.textSecondary),
                        ),
                      ],
                    ],
                  ),
                ),
                if (widget.trailing != null) ...<Widget>[
                  const SizedBox(width: KansoSpacing.s12),
                  widget.trailing!,
                ] else if (interactive) ...<Widget>[
                  const SizedBox(width: KansoSpacing.s8),
                  Icon(
                    Icons.chevron_right_rounded,
                    size: 16,
                    color: t.textTertiary,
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

/// Modal inset sheet wrapper preserving concentric corners.
class KansoInsetSheet {
  KansoInsetSheet._();

  static Future<T?> show<T>(
    BuildContext context, {
    required String title,
    required Widget child,
    GlobalKey? anchorKey,
    Rect? anchorRect,
  }) {
    final isWide = MediaQuery.sizeOf(context).width >= 760;
    final resolvedAnchor = anchorRect ?? kansoAnchorRect(anchorKey);
    final screenSize = MediaQuery.sizeOf(context);
    final estSheetW = screenSize.width < 592 ? screenSize.width - 32 : 560.0;
    final estSheetH = screenSize.height * 0.65;
    final estRect = isWide
        ? Rect.fromCenter(
            center: screenSize.center(Offset.zero),
            width: estSheetW,
            height: estSheetH,
          )
        : Rect.fromLTWH(
            16,
            screenSize.height - estSheetH - 16,
            estSheetW,
            estSheetH,
          );
    final origin = resolvedAnchor != null
        ? kansoOriginAlignment(resolvedAnchor, estRect)
        : (isWide ? Alignment.center : Alignment.bottomCenter);

    return showGeneralDialog<T>(
      context: context,
      barrierDismissible: true,
      barrierLabel: '关闭弹窗',
      barrierColor: KansoColors.clearGlassScrim.withValues(alpha: 0.44),
      transitionDuration: const Duration(milliseconds: 260),
      pageBuilder: (ctx, _, _) {
        final t = ctx.kanso;
        final sheet = Material(
          type: MaterialType.transparency,
          child: ConstrainedBox(
            constraints: BoxConstraints(
              maxWidth: 560,
              maxHeight: MediaQuery.sizeOf(ctx).height * 0.85,
            ),
            child: DecoratedBox(
              decoration: ShapeDecoration(
                color: t.surfaceElevated,
                shape: KansoShapes.squircle(
                  KansoRadii.outer,
                  side: BorderSide(
                    color: t.glassRim,
                    width: KansoRadii.hairlineWidth(ctx),
                  ),
                ),
                shadows: <BoxShadow>[
                  BoxShadow(
                    color: KansoColors.clearGlassScrim.withValues(alpha: 0.42),
                    blurRadius: 34,
                    offset: const Offset(0, 14),
                  ),
                ],
              ),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: <Widget>[
                  Padding(
                    padding: const EdgeInsets.fromLTRB(
                      KansoSpacing.s20,
                      KansoSpacing.s12,
                      KansoSpacing.s12,
                      KansoSpacing.s12,
                    ),
                    child: Row(
                      children: <Widget>[
                        Expanded(
                          child: Text(
                            title,
                            style: KansoTypography.titleSection(t.textPrimary),
                          ),
                        ),
                        IconButton(
                          visualDensity: VisualDensity.compact,
                          onPressed: () => Navigator.of(ctx).pop(),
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
                    height: KansoRadii.hairlineWidth(ctx),
                    thickness: KansoRadii.hairlineWidth(ctx),
                    color: t.borderHairline,
                  ),
                  Flexible(
                    child: SingleChildScrollView(
                      padding: const EdgeInsets.fromLTRB(
                        KansoSpacing.s20,
                        KansoSpacing.s8,
                        KansoSpacing.s20,
                        KansoSpacing.s20,
                      ),
                      child: child,
                    ),
                  ),
                ],
              ),
            ),
          ),
        );
        return Padding(
          padding: EdgeInsets.only(
            left: KansoSpacing.s16,
            right: KansoSpacing.s16,
            bottom: MediaQuery.viewInsetsOf(ctx).bottom + KansoSpacing.s16,
          ),
          child: Align(
            alignment: isWide ? Alignment.center : Alignment.bottomCenter,
            child: sheet,
          ),
        );
      },
      transitionBuilder: (ctx, animation, _, child) {
        if (MediaQuery.disableAnimationsOf(ctx)) return child;
        final curved = CurvedAnimation(
          parent: animation,
          curve: const Cubic(0.16, 1.0, 0.3, 1.0),
          reverseCurve: Curves.easeIn,
        );
        return FadeTransition(
          opacity: curved,
          child: ScaleTransition(
            alignment: origin,
            scale: Tween<double>(
              begin: resolvedAnchor != null ? 0.80 : (isWide ? 0.93 : 0.97),
              end: 1.0,
            ).animate(curved),
            child: SlideTransition(
              position: Tween<Offset>(
                begin: resolvedAnchor != null
                    ? Offset(origin.x * 0.04, origin.y * 0.04)
                    : Offset(0, isWide ? 0.03 : 0.12),
                end: Offset.zero,
              ).animate(curved),
              child: child,
            ),
          ),
        );
      },
    );
  }
}

/// Interactive desktop global hotkey recorder tile.
class KansoHotkeyRecorderTile extends StatefulWidget {
  const KansoHotkeyRecorderTile({
    super.key,
    required this.title,
    required this.shortcutLabel,
    required this.onRecorded,
  });

  final String title;
  final String shortcutLabel;
  final ValueChanged<String> onRecorded;

  @override
  State<KansoHotkeyRecorderTile> createState() =>
      _KansoHotkeyRecorderTileState();
}

class _KansoHotkeyRecorderTileState extends State<KansoHotkeyRecorderTile> {
  final FocusNode _focusNode = FocusNode();
  bool _recording = false;

  @override
  void dispose() {
    _focusNode.dispose();
    super.dispose();
  }

  KeyEventResult _handleKey(FocusNode node, KeyEvent event) {
    if (!_recording || event is! KeyDownEvent) return KeyEventResult.ignored;
    final k = event.logicalKey;
    if (k == LogicalKeyboardKey.escape) {
      setState(() => _recording = false);
      return KeyEventResult.handled;
    }
    if (k == LogicalKeyboardKey.controlLeft ||
        k == LogicalKeyboardKey.controlRight ||
        k == LogicalKeyboardKey.altLeft ||
        k == LogicalKeyboardKey.altRight ||
        k == LogicalKeyboardKey.shiftLeft ||
        k == LogicalKeyboardKey.shiftRight ||
        k == LogicalKeyboardKey.metaLeft ||
        k == LogicalKeyboardKey.metaRight) {
      return KeyEventResult.handled;
    }
    final parts = <String>[];
    final kb = HardwareKeyboard.instance;
    if (kb.isControlPressed) parts.add('Ctrl');
    if (kb.isAltPressed) parts.add('Alt');
    if (kb.isShiftPressed) parts.add('Shift');
    if (kb.isMetaPressed) parts.add('Meta');
    parts.add(k.keyLabel.isEmpty ? k.debugName ?? 'Key' : k.keyLabel);
    final label = parts.join('+');
    setState(() => _recording = false);
    widget.onRecorded(label);
    return KeyEventResult.handled;
  }

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    return Focus(
      focusNode: _focusNode,
      onKeyEvent: _handleKey,
      child: KansoSettingsRow(
        title: widget.title,
        subtitle: _recording ? '请按下组合键，按 Esc 取消' : '点击录制全局快捷键',
        onTap: () {
          setState(() => _recording = !_recording);
          if (_recording) _focusNode.requestFocus();
        },
        trailing: Container(
          padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
          decoration: BoxDecoration(
            color: _recording ? t.accentSoft : t.surfaceSubtle,
            borderRadius: BorderRadius.circular(KansoRadii.control),
            border: Border.all(
              color: _recording ? t.accent : t.borderHairline,
              width: KansoRadii.hairlineWidth(context),
            ),
          ),
          child: Text(
            _recording ? '等待输入...' : widget.shortcutLabel,
            style: KansoTypography.codeMono(
              _recording ? t.accent : t.textPrimary,
            ),
          ),
        ),
      ),
    );
  }
}
