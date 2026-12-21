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

/// Honest network quality rating (`优` / `良` / `中` / `差`) strictly derived
/// from real measured RTT (`ms`). Renders nothing when unmeasured.
class KansoQualityBadge extends StatelessWidget {
  const KansoQualityBadge({
    super.key,
    this.rttMs,
    this.isError = false,
    this.solid = false,
    this.compact = false,
  });

  final int? rttMs;
  final bool isError;
  final bool solid;
  final bool compact;

  /// Pure grading helper shared across UI views.
  static (String label, KansoStatusKind kind)? gradeOf(
    int? rttMs, {
    bool isError = false,
  }) {
    if (isError) return ('差', KansoStatusKind.error);
    if (rttMs == null) return null;
    if (rttMs <= 120) return ('优', KansoStatusKind.good);
    if (rttMs <= 260) return ('良', KansoStatusKind.good);
    if (rttMs <= 500) return ('中', KansoStatusKind.warn);
    return ('差', KansoStatusKind.error);
  }

  @override
  Widget build(BuildContext context) {
    final g = gradeOf(rttMs, isError: isError);
    if (g == null) return const SizedBox.shrink();
    final t = context.kanso;
    final accent = switch (g.$2) {
      KansoStatusKind.good => t.statusGood,
      KansoStatusKind.warn => t.statusWarn,
      KansoStatusKind.error => t.statusError,
      KansoStatusKind.neutral => t.textTertiary,
    };
    final bg = solid ? accent : accent.withValues(alpha: 0.16);
    final fg = solid
        ? (t.isDark ? KansoColors.darkCanvas : KansoColors.onAccentLight)
        : accent;
    return Container(
      padding: EdgeInsets.symmetric(
        horizontal: compact ? 5 : 7,
        vertical: compact ? 1.5 : 2,
      ),
      decoration: BoxDecoration(
        color: bg,
        borderRadius: BorderRadius.circular(compact ? 5 : 6),
      ),
      child: Text(
        g.$1,
        maxLines: 1,
        softWrap: false,
        style: KansoTypography.badgeMicro(fg).copyWith(
          fontSize: compact ? 10 : 11,
          fontWeight: FontWeight.w700,
        ),
      ),
    );
  }
}

/// Tabular latency badge with real `优/良/中/差` rating (`—` when unmeasured).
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
      if (v <= 260) return ('$v ms', t.statusGood, KansoStatusKind.good);
      if (v <= 500) return ('$v ms', t.statusWarn, KansoStatusKind.warn);
      return ('$v ms', t.statusError, KansoStatusKind.error);
    }();

    return Row(
      mainAxisSize: MainAxisSize.min,
      children: <Widget>[
        if (rttMs != null || isError) ...<Widget>[
          KansoQualityBadge(rttMs: rttMs, isError: isError, compact: true),
          const SizedBox(width: 5),
        ],
        Text(
          label,
          style: KansoTypography.metricInline(color),
        ),
        const SizedBox(width: 5),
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
