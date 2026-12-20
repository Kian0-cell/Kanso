import 'package:material_ui/material_ui.dart';

import '../kanso_colors.dart';
import '../kanso_spacing.dart';
import '../kanso_typography.dart';

enum KansoStatusKind {
  good,
  warn,
  error,
  neutral,
}

/// DPR-snapped `6px` status dot ensuring crisp edges at `124%` / `125%` / `150%`.
class KansoStatusDot extends StatelessWidget {
  const KansoStatusDot({
    super.key,
    required this.kind,
    this.size = 6,
  });

  final KansoStatusKind kind;
  final double size;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final snapped = KansoRadii.snapToPixel(context, size);
    final color = switch (kind) {
      KansoStatusKind.good => t.statusGood,
      KansoStatusKind.warn => t.statusWarn,
      KansoStatusKind.error => t.statusError,
      KansoStatusKind.neutral => t.textTertiary,
    };
    return SizedBox(
      width: snapped,
      height: snapped,
      child: DecoratedBox(
        decoration: BoxDecoration(
          color: color,
          shape: BoxShape.circle,
        ),
      ),
    );
  }
}

/// Tabular latency badge (`—` when unmeasured — zero fake RTT).
class KansoLatencyBadge extends StatelessWidget {
  const KansoLatencyBadge({
    super.key,
    this.rttMs,
    this.isError = false,
  });

  final int? rttMs;
  final bool isError;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final (label, color, kind) = () {
      if (isError) return ('超时', t.statusError, KansoStatusKind.error);
      if (rttMs == null) return ('—', t.textTertiary, KansoStatusKind.neutral);
      final v = rttMs!;
      if (v <= 120) return ('$v ms', t.statusGood, KansoStatusKind.good);
      if (v <= 260) return ('$v ms', t.statusWarn, KansoStatusKind.warn);
      return ('$v ms', t.statusError, KansoStatusKind.error);
    }();

    return Row(
      mainAxisSize: MainAxisSize.min,
      children: <Widget>[
        Text(
          label,
          style: KansoTypography.metricInline(color),
        ),
        const SizedBox(width: 6),
        KansoStatusDot(kind: kind),
      ],
    );
  }
}

/// Micro action badge (`PROXY` / `DIRECT` / `REJECT` / custom label).
class KansoRuleChip extends StatelessWidget {
  const KansoRuleChip({
    super.key,
    required this.label,
    this.tone = KansoStatusKind.neutral,
  });

  final String label;
  final KansoStatusKind tone;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final (bg, fg) = switch (tone) {
      KansoStatusKind.good => (
          t.statusGood.withValues(alpha: 0.12),
          t.statusGood,
        ),
      KansoStatusKind.warn => (
          t.statusWarn.withValues(alpha: 0.14),
          t.statusWarn,
        ),
      KansoStatusKind.error => (
          t.statusError.withValues(alpha: 0.14),
          t.statusError,
        ),
      KansoStatusKind.neutral => (
          t.surfaceSubtle,
          t.textSecondary,
        ),
    };
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 2),
      decoration: BoxDecoration(
        color: bg,
        borderRadius: BorderRadius.circular(6),
      ),
      child: Text(
        label,
        maxLines: 1,
        softWrap: false,
        style: KansoTypography.badgeMicro(fg),
      ),
    );
  }
}
