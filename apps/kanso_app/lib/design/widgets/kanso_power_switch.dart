import 'dart:math' as math;

import 'package:material_ui/material_ui.dart';

import '../kanso_colors.dart';
import '../kanso_haptics.dart';
import '../kanso_motion.dart';
import '../kanso_spacing.dart';

/// Connection state displayed by [KansoPowerSwitch].
enum KansoConnectionVisualState {
  disconnected,
  connecting,
  connected,
  error,
}

/// Primary hero power switch with press scale (`0.97`, `90ms`), connecting arc,
/// and `4px` double-decay shake on error.
class KansoPowerSwitch extends StatefulWidget {
  const KansoPowerSwitch({
    super.key,
    required this.state,
    required this.onToggle,
    this.size = 64,
    this.motionTier = KansoMotionTier.standard,
  });

  final KansoConnectionVisualState state;
  final VoidCallback onToggle;
  final double size;
  final KansoMotionTier motionTier;

  @override
  State<KansoPowerSwitch> createState() => _KansoPowerSwitchState();
}

class _KansoPowerSwitchState extends State<KansoPowerSwitch>
    with TickerProviderStateMixin {
  bool _pressed = false;
  bool _hovered = false;
  late final AnimationController _spinController;
  late final AnimationController _shakeController;
  late final AnimationController _pulseController;

  @override
  void initState() {
    super.initState();
    _spinController = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 1100),
    );
    _shakeController = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 360),
    );
    _pulseController = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 2200),
    );
    _syncSpin();
  }

  @override
  void didUpdateWidget(covariant KansoPowerSwitch oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.state != widget.state ||
        oldWidget.motionTier != widget.motionTier) {
      _syncSpin();
      if (widget.state == KansoConnectionVisualState.error &&
          widget.motionTier != KansoMotionTier.none) {
        _shakeController.forward(from: 0);
      }
    }
  }

  void _syncSpin() {
    if (widget.state == KansoConnectionVisualState.connecting &&
        widget.motionTier != KansoMotionTier.none) {
      _spinController.repeat();
    } else {
      _spinController.stop();
    }
    if (widget.state == KansoConnectionVisualState.connected &&
        widget.motionTier == KansoMotionTier.standard) {
      _pulseController.repeat();
    } else {
      _pulseController.stop();
      _pulseController.value = 0;
    }
  }

  @override
  void dispose() {
    _spinController.dispose();
    _shakeController.dispose();
    _pulseController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final disableAnim = widget.motionTier == KansoMotionTier.none ||
        MediaQuery.disableAnimationsOf(context);

    final (bg, fg, ring) = switch (widget.state) {
      KansoConnectionVisualState.connected => (
          t.accent,
          t.onAccent,
          t.accent.withValues(alpha: 0.25),
        ),
      KansoConnectionVisualState.connecting => (
          t.accentSoft,
          t.accent,
          t.accent,
        ),
      KansoConnectionVisualState.error => (
          t.statusError.withValues(alpha: 0.14),
          t.statusError,
          t.statusError,
        ),
      KansoConnectionVisualState.disconnected => (
          t.surfaceSubtle,
          t.textPrimary,
          t.borderHairline,
        ),
    };

    return RepaintBoundary(
      child: AnimatedBuilder(
        animation: Listenable.merge(<Listenable>[
          _shakeController,
          _spinController,
          _pulseController,
        ]),
        builder: (context, child) {
          final p = _shakeController.value;
          final dx = disableAnim || p == 0
              ? 0.0
              : math.sin(p * math.pi * 4) * (1 - p) * 4.0;
          return Transform.translate(
            offset: Offset(dx, 0),
            child: child,
          );
        },
        child: Semantics(
          button: true,
          toggled: widget.state == KansoConnectionVisualState.connected,
          label: switch (widget.state) {
            KansoConnectionVisualState.connected => '断开连接',
            KansoConnectionVisualState.connecting => '连接中',
            KansoConnectionVisualState.error => '重试连接',
            KansoConnectionVisualState.disconnected => '启动连接',
          },
          child: MouseRegion(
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
                KansoHaptics.medium();
                widget.onToggle();
              },
              child: AnimatedScale(
                scale: disableAnim
                    ? 1.0
                    : (_pressed ? 0.92 : (_hovered ? 1.04 : 1.0)),
                duration: disableAnim
                    ? Duration.zero
                    : (_pressed
                        ? KansoMotion.durationPress
                        : const Duration(milliseconds: 240)),
                curve: _pressed ? KansoMotion.curveEaseOut : Curves.easeOutBack,
                child: SizedBox(
                  width: widget.size,
                  height: widget.size,
                  child: Stack(
                    alignment: Alignment.center,
                    children: <Widget>[
                      if (widget.state == KansoConnectionVisualState.connected &&
                          !disableAnim)
                        AnimatedBuilder(
                          animation: _pulseController,
                          builder: (context, _) {
                            final v1 = _pulseController.value;
                            final v2 = (v1 + 0.5) % 1.0;
                            return Stack(
                              alignment: Alignment.center,
                              children: <Widget>[
                                Transform.scale(
                                  scale: 1.0 + v1 * 0.34,
                                  child: Container(
                                    width: widget.size,
                                    height: widget.size,
                                    decoration: BoxDecoration(
                                      shape: BoxShape.circle,
                                      border: Border.all(
                                        color: t.accent
                                            .withValues(alpha: (1.0 - v1) * 0.30),
                                        width: 1.8,
                                      ),
                                    ),
                                  ),
                                ),
                                Transform.scale(
                                  scale: 1.0 + v2 * 0.34,
                                  child: Container(
                                    width: widget.size,
                                    height: widget.size,
                                    decoration: BoxDecoration(
                                      shape: BoxShape.circle,
                                      border: Border.all(
                                        color: t.accent
                                            .withValues(alpha: (1.0 - v2) * 0.22),
                                        width: 1.4,
                                      ),
                                    ),
                                  ),
                                ),
                              ],
                            );
                          },
                        ),
                      AnimatedContainer(
                        duration: disableAnim
                            ? Duration.zero
                            : KansoMotion.durationFast,
                        width: widget.size,
                        height: widget.size,
                        decoration: BoxDecoration(
                          shape: BoxShape.circle,
                          color: bg,
                          border: Border.all(
                            color: widget.state ==
                                    KansoConnectionVisualState.connecting
                                ? t.borderHairline
                                : ring,
                            width: KansoRadii.hairlineWidth(context),
                          ),
                          boxShadow: widget.state ==
                                  KansoConnectionVisualState.connected
                              ? <BoxShadow>[
                                  BoxShadow(
                                    color: t.accent.withValues(
                                      alpha: _hovered ? 0.52 : 0.38,
                                    ),
                                    blurRadius: _hovered ? 28 : 20,
                                    spreadRadius: _hovered ? 0 : -2,
                                  ),
                                ]
                              : widget.state == KansoConnectionVisualState.error
                                  ? <BoxShadow>[
                                      BoxShadow(
                                        color: t.statusError
                                            .withValues(alpha: 0.32),
                                        blurRadius: 18,
                                        spreadRadius: -2,
                                      ),
                                    ]
                                  : _hovered
                                      ? <BoxShadow>[
                                          BoxShadow(
                                            color: t.accent
                                                .withValues(alpha: 0.16),
                                            blurRadius: 16,
                                            spreadRadius: -2,
                                          ),
                                        ]
                                      : const <BoxShadow>[],
                        ),
                        child: Icon(
                          Icons.power_settings_new_rounded,
                          size: widget.size * 0.44,
                          color: fg,
                        ),
                      ),
                      if (widget.state == KansoConnectionVisualState.connecting)
                        RotationTransition(
                          turns: _spinController,
                          child: CustomPaint(
                            size: Size.square(widget.size),
                            painter: _ConnectingArcPainter(color: ring),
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
    );
  }
}

class _ConnectingArcPainter extends CustomPainter {
  const _ConnectingArcPainter({required this.color});

  final Color color;

  @override
  void paint(Canvas canvas, Size size) {
    final paint = Paint()
      ..color = color
      ..strokeWidth = 2.0
      ..style = PaintingStyle.stroke
      ..strokeCap = StrokeCap.round;
    final rect = Offset.zero & size;
    canvas.drawArc(rect.deflate(1.5), -math.pi / 2, math.pi * 0.72, false, paint);
  }

  @override
  bool shouldRepaint(covariant _ConnectingArcPainter oldDelegate) =>
      oldDelegate.color != color;
}
