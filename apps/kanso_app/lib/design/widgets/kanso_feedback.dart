import 'dart:async';

import 'package:material_ui/material_ui.dart';

import '../kanso_colors.dart';
import '../kanso_motion.dart';
import '../kanso_spacing.dart';
import '../kanso_typography.dart';
import 'kanso_indicators.dart';

/// Crisp honest empty state shown when no real subscriptions/data exist.
class KansoEmptyState extends StatelessWidget {
  const KansoEmptyState({
    super.key,
    required this.icon,
    required this.title,
    required this.description,
    this.actionLabel,
    this.onAction,
  });

  final IconData icon;
  final String title;
  final String description;
  final String? actionLabel;
  final VoidCallback? onAction;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    return Center(
      child: Padding(
        padding: const EdgeInsets.all(KansoSpacing.s24),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: <Widget>[
            Container(
              width: 48,
              height: 48,
              decoration: BoxDecoration(
                color: t.surfaceSubtle,
                borderRadius: BorderRadius.circular(KansoRadii.inner),
              ),
              child: Icon(icon, size: 22, color: t.textSecondary),
            ),
            const SizedBox(height: KansoSpacing.s12),
            Text(
              title,
              textAlign: TextAlign.center,
              style: KansoTypography.titleSection(t.textPrimary),
            ),
            const SizedBox(height: KansoSpacing.s4),
            ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 340),
              child: Text(
                description,
                textAlign: TextAlign.center,
                style: KansoTypography.bodySecondary(t.textSecondary),
              ),
            ),
            if (actionLabel != null && onAction != null) ...<Widget>[
              const SizedBox(height: KansoSpacing.s16),
              FilledButton(
                onPressed: onAction,
                child: Text(actionLabel!),
              ),
            ],
          ],
        ),
      ),
    );
  }
}

/// Top-center transient toast (`2.0s` default) that never obscures the bottom bar.
class KansoToast {
  KansoToast._();

  static OverlayEntry? _active;
  static Timer? _timer;

  static void show(
    BuildContext context, {
    required String message,
    KansoStatusKind tone = KansoStatusKind.neutral,
    Duration duration = KansoMotion.durationToast,
  }) {
    _timer?.cancel();
    _active?.remove();
    _active = null;

    final overlay = Overlay.maybeOf(context);
    if (overlay == null) return;

    final entry = OverlayEntry(
      builder: (ctx) => _KansoToastOverlay(
        message: message,
        tone: tone,
        duration: duration,
      ),
    );
    _active = entry;
    overlay.insert(entry);
    _timer = Timer(duration, () {
      _active?.remove();
      _active = null;
    });
  }
}

class _KansoToastOverlay extends StatefulWidget {
  const _KansoToastOverlay({
    required this.message,
    required this.tone,
    required this.duration,
  });

  final String message;
  final KansoStatusKind tone;
  final Duration duration;

  @override
  State<_KansoToastOverlay> createState() => _KansoToastOverlayState();
}

class _KansoToastOverlayState extends State<_KansoToastOverlay>
    with SingleTickerProviderStateMixin {
  late final AnimationController _ctrl;
  late final Animation<double> _fade;
  late final Animation<Offset> _slide;

  @override
  void initState() {
    super.initState();
    _ctrl = AnimationController(
      vsync: this,
      duration: KansoMotion.durationTab,
    );
    _fade = CurvedAnimation(parent: _ctrl, curve: KansoMotion.curveEaseOut);
    _slide = Tween<Offset>(
      begin: const Offset(0, -0.45),
      end: Offset.zero,
    ).animate(CurvedAnimation(parent: _ctrl, curve: Curves.easeOutBack));
    _ctrl.forward();
  }

  @override
  void dispose() {
    _ctrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final tint = switch (widget.tone) {
      KansoStatusKind.good => t.statusGood,
      KansoStatusKind.warn => t.statusWarn,
      KansoStatusKind.error => t.statusError,
      KansoStatusKind.neutral => t.accent,
    };
    return Positioned(
      top: MediaQuery.paddingOf(context).top + KansoSpacing.s16,
      left: KansoSpacing.s24,
      right: KansoSpacing.s24,
      child: IgnorePointer(
        child: Material(
          type: MaterialType.transparency,
          child: Center(
            child: FadeTransition(
              opacity: _fade,
              child: SlideTransition(
                position: _slide,
                child: DecoratedBox(
                  decoration: BoxDecoration(
                    color: t.surfaceElevated,
                    borderRadius: BorderRadius.circular(KansoRadii.pill),
                    border: Border.all(
                      color: tint.withValues(alpha: 0.35),
                      width: KansoRadii.hairlineWidth(context),
                    ),
                    boxShadow: <BoxShadow>[
                      BoxShadow(
                        color: KansoColors.clearGlassScrim.withValues(alpha: 0.25),
                        blurRadius: 20,
                        offset: const Offset(0, 8),
                      ),
                    ],
                  ),
                  child: Padding(
                    padding: const EdgeInsets.symmetric(
                      horizontal: KansoSpacing.s16,
                      vertical: KansoSpacing.s8 + 2,
                    ),
                    child: Row(
                      mainAxisSize: MainAxisSize.min,
                      children: <Widget>[
                        KansoStatusDot(kind: widget.tone),
                        const SizedBox(width: KansoSpacing.s8),
                        Flexible(
                          child: Text(
                            widget.message,
                            maxLines: 2,
                            overflow: TextOverflow.ellipsis,
                            style: KansoTypography.bodySecondary(t.textPrimary)
                                .copyWith(decoration: TextDecoration.none),
                          ),
                        ),
                      ],
                    ),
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

/// Persistent single-line dismissible in-page banner.
class KansoInlineBanner extends StatelessWidget {
  const KansoInlineBanner({
    super.key,
    required this.message,
    this.tone = KansoStatusKind.warn,
    this.actionLabel,
    this.onAction,
    this.onDismiss,
  });

  final String message;
  final KansoStatusKind tone;
  final String? actionLabel;
  final VoidCallback? onAction;
  final VoidCallback? onDismiss;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final tint = switch (tone) {
      KansoStatusKind.good => t.statusGood,
      KansoStatusKind.warn => t.statusWarn,
      KansoStatusKind.error => t.statusError,
      KansoStatusKind.neutral => t.accent,
    };
    return Container(
      padding: const EdgeInsets.symmetric(
        horizontal: KansoSpacing.s12,
        vertical: KansoSpacing.s8,
      ),
      decoration: BoxDecoration(
        color: tint.withValues(alpha: 0.10),
        borderRadius: BorderRadius.circular(KansoRadii.inner),
        border: Border.all(
          color: tint.withValues(alpha: 0.25),
          width: KansoRadii.hairlineWidth(context),
        ),
      ),
      child: Row(
        children: <Widget>[
          KansoStatusDot(kind: tone),
          const SizedBox(width: KansoSpacing.s8),
          Expanded(
            child: Text(
              message,
              style: KansoTypography.bodySecondary(t.textPrimary),
            ),
          ),
          if (actionLabel != null && onAction != null)
            TextButton(
              onPressed: onAction,
              child: Text(actionLabel!),
            ),
          if (onDismiss != null)
            IconButton(
              iconSize: 16,
              visualDensity: VisualDensity.compact,
              onPressed: onDismiss,
              icon: Icon(Icons.close_rounded, color: t.textSecondary),
              tooltip: '忽略',
            ),
        ],
      ),
    );
  }
}

/// Secondary confirmation dialog for destructive or wildcard MITM actions.
class KansoConfirmDialog {
  KansoConfirmDialog._();

  static Future<bool> show(
    BuildContext context, {
    required String title,
    required String message,
    String confirmLabel = '确认',
    String cancelLabel = '取消',
    bool destructive = false,
  }) async {
    final res = await showGeneralDialog<bool>(
      context: context,
      barrierDismissible: true,
      barrierLabel: '关闭对话框',
      barrierColor: KansoColors.clearGlassScrim.withValues(alpha: 0.46),
      transitionDuration: const Duration(milliseconds: 210),
      pageBuilder: (ctx, _, _) {
        final t = ctx.kanso;
        return Center(
          child: Material(
            type: MaterialType.transparency,
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 400),
              child: Container(
                margin: const EdgeInsets.all(KansoSpacing.s24),
                padding: const EdgeInsets.all(KansoSpacing.s20),
                decoration: BoxDecoration(
                  color: t.surfaceElevated,
                  borderRadius: BorderRadius.circular(KansoRadii.card),
                  border: Border.all(
                    color: t.borderHairline,
                    width: KansoRadii.hairlineWidth(ctx),
                  ),
                  boxShadow: <BoxShadow>[
                    BoxShadow(
                      color: KansoColors.clearGlassScrim.withValues(alpha: 0.36),
                      blurRadius: 28,
                      offset: const Offset(0, 10),
                    ),
                  ],
                ),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      title,
                      style: KansoTypography.titleSection(t.textPrimary),
                    ),
                    const SizedBox(height: KansoSpacing.s8),
                    Text(
                      message,
                      style: KansoTypography.bodySecondary(t.textSecondary)
                          .copyWith(fontSize: 13),
                    ),
                    const SizedBox(height: KansoSpacing.s20),
                    Row(
                      mainAxisAlignment: MainAxisAlignment.end,
                      children: <Widget>[
                        OutlinedButton(
                          onPressed: () => Navigator.of(ctx).pop(false),
                          child: Text(cancelLabel),
                        ),
                        const SizedBox(width: KansoSpacing.s8),
                        FilledButton(
                          style: destructive
                              ? FilledButton.styleFrom(
                                  backgroundColor: t.statusError,
                                  foregroundColor: KansoColors.onAccentLight,
                                )
                              : null,
                          onPressed: () => Navigator.of(ctx).pop(true),
                          child: Text(confirmLabel),
                        ),
                      ],
                    ),
                  ],
                ),
              ),
            ),
          ),
        );
      },
      transitionBuilder: (ctx, anim, _, child) {
        if (MediaQuery.disableAnimationsOf(ctx)) return child;
        final curved = CurvedAnimation(
          parent: anim,
          curve: const Cubic(0.18, 1.0, 0.28, 1.0),
        );
        return FadeTransition(
          opacity: curved,
          child: ScaleTransition(
            scale: Tween<double>(begin: 0.93, end: 1.0).animate(curved),
            child: child,
          ),
        );
      },
    );
    return res ?? false;
  }
}

/// Local skeleton placeholder that only appears after `> 120ms` delay.
class KansoSkeletonBlock extends StatefulWidget {
  const KansoSkeletonBlock({
    super.key,
    this.width = double.infinity,
    this.height = 14,
    this.borderRadius = KansoRadii.control,
  });

  final double width;
  final double height;
  final double borderRadius;

  @override
  State<KansoSkeletonBlock> createState() => _KansoSkeletonBlockState();
}

class _KansoSkeletonBlockState extends State<KansoSkeletonBlock> {
  bool _visible = false;
  Timer? _delayTimer;

  @override
  void initState() {
    super.initState();
    _delayTimer = Timer(const Duration(milliseconds: 120), () {
      if (mounted) setState(() => _visible = true);
    });
  }

  @override
  void dispose() {
    _delayTimer?.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    if (!_visible) {
      return SizedBox(width: widget.width, height: widget.height);
    }
    final t = context.kanso;
    return Container(
      width: widget.width,
      height: widget.height,
      decoration: BoxDecoration(
        color: t.surfaceSubtle,
        borderRadius: BorderRadius.circular(widget.borderRadius),
      ),
    );
  }
}
