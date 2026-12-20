import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../kanso_colors.dart';
import '../kanso_spacing.dart';
import '../kanso_typography.dart';
import 'kanso_indicators.dart';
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
            left: KansoSpacing.s8,
            bottom: KansoSpacing.s8,
          ),
          child: Text(
            title,
            style: KansoTypography.bodySecondary(t.textSecondary)
                .copyWith(fontWeight: FontWeight.w600),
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

/// Single settings row displaying optional effect badge (`热重载` / `需重连`).
class KansoSettingsRow extends StatelessWidget {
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
  Widget build(BuildContext context) {
    final t = context.kanso;
    final minH = KansoSpacing.primaryControlHeight + 12;
    return InkWell(
      onTap: onTap,
      child: ConstrainedBox(
        constraints: BoxConstraints(minHeight: minH),
        child: Padding(
          padding: const EdgeInsets.symmetric(
            horizontal: KansoSpacing.s16,
            vertical: KansoSpacing.s12,
          ),
          child: Row(
            children: <Widget>[
              if (leading != null) ...<Widget>[
                leading!,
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
                            title,
                            style: KansoTypography.bodyPrimary(t.textPrimary),
                          ),
                        ),
                        if (effect != KansoSettingEffect.instant) ...<Widget>[
                          const SizedBox(width: KansoSpacing.s8),
                          KansoRuleChip(
                            label: effect == KansoSettingEffect.hotReload
                                ? '热重载'
                                : '需重连',
                            tone: effect == KansoSettingEffect.hotReload
                                ? KansoStatusKind.good
                                : KansoStatusKind.warn,
                          ),
                        ],
                      ],
                    ),
                    if (subtitle != null) ...<Widget>[
                      const SizedBox(height: 2),
                      Text(
                        subtitle!,
                        style: KansoTypography.bodySecondary(t.textSecondary),
                      ),
                    ],
                  ],
                ),
              ),
              if (trailing != null) ...<Widget>[
                const SizedBox(width: KansoSpacing.s12),
                trailing!,
              ],
            ],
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
  }) {
    final isWide = MediaQuery.sizeOf(context).width >= 760;
    return showGeneralDialog<T>(
      context: context,
      barrierDismissible: true,
      barrierLabel: '关闭弹窗',
      barrierColor: KansoColors.clearGlassScrim.withValues(alpha: 0.48),
      transitionDuration: const Duration(milliseconds: 240),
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
              decoration: BoxDecoration(
                color: t.surfaceElevated,
                borderRadius: BorderRadius.circular(KansoRadii.outer),
                border: Border.all(
                  color: t.glassRim,
                  width: KansoRadii.hairlineWidth(ctx),
                ),
                boxShadow: <BoxShadow>[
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
                      KansoSpacing.s16,
                      KansoSpacing.s12,
                      KansoSpacing.s8,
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
                          onPressed: () => Navigator.of(ctx).pop(),
                          icon: Icon(Icons.close_rounded, color: t.textSecondary),
                          tooltip: '关闭',
                        ),
                      ],
                    ),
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
          curve: const Cubic(0.18, 1.0, 0.28, 1.0),
          reverseCurve: Curves.easeIn,
        );
        return FadeTransition(
          opacity: curved,
          child: ScaleTransition(
            scale: Tween<double>(begin: isWide ? 0.93 : 0.98, end: 1.0)
                .animate(curved),
            child: SlideTransition(
              position: Tween<Offset>(
                begin: Offset(0, isWide ? 0.04 : 0.14),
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
