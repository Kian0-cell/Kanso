import 'package:material_ui/material_ui.dart';

import '../kanso_colors.dart';
import '../kanso_spacing.dart';
import '../kanso_typography.dart';

/// Compact `48×18` 24h Sparkline for node rows. Shows a crisp muted baseline
/// when [samples] is empty (zero fake curves).
class KansoSparkline extends StatelessWidget {
  const KansoSparkline({
    super.key,
    required this.samples,
    this.width = 48,
    this.height = 18,
    this.color,
  });

  final List<double> samples;
  final double width;
  final double height;
  final Color? color;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    return RepaintBoundary(
      child: CustomPaint(
        size: Size(width, height),
        painter: _SparklinePainter(
          samples: samples,
          lineColor: color ?? t.accent,
          mutedColor: t.borderHairline,
        ),
      ),
    );
  }
}

class _SparklinePainter extends CustomPainter {
  const _SparklinePainter({
    required this.samples,
    required this.lineColor,
    required this.mutedColor,
  });

  final List<double> samples;
  final Color lineColor;
  final Color mutedColor;

  @override
  void paint(Canvas canvas, Size size) {
    if (samples.length < 2) {
      final p = Paint()
        ..color = mutedColor
        ..strokeWidth = 1.0
        ..style = PaintingStyle.stroke;
      final y = size.height / 2;
      canvas.drawLine(Offset(2, y), Offset(size.width - 2, y), p);
      return;
    }

    var minV = samples.first;
    var maxV = samples.first;
    for (final v in samples) {
      if (v < minV) minV = v;
      if (v > maxV) maxV = v;
    }
    final span = (maxV - minV) <= 0.001 ? 1.0 : (maxV - minV);
    final path = Path();
    for (var i = 0; i < samples.length; i++) {
      final x = (i / (samples.length - 1)) * size.width;
      final norm = (samples[i] - minV) / span;
      final y = size.height - 2 - norm * (size.height - 4);
      if (i == 0) {
        path.moveTo(x, y);
      } else {
        path.lineTo(x, y);
      }
    }
    final paint = Paint()
      ..color = lineColor
      ..strokeWidth = 1.5
      ..style = PaintingStyle.stroke
      ..strokeCap = StrokeCap.round
      ..strokeJoin = StrokeJoin.round;
    canvas.drawPath(path, paint);
  }

  @override
  bool shouldRepaint(covariant _SparklinePainter oldDelegate) =>
      oldDelegate.samples != samples ||
      oldDelegate.lineColor != lineColor ||
      oldDelegate.mutedColor != mutedColor;
}

/// Event marker overlaid as a diamond on [KansoHealthChart].
@immutable
class KansoHealthPoint {
  const KansoHealthPoint({
    required this.p50Ms,
    required this.p95Ms,
    this.isEvent = false,
  });

  final double p50Ms;
  final double p95Ms;
  final bool isEvent;
}

/// P50/P95 health band chart with diamond event markers.
/// Shows an honest `暂无历史采样` placeholder when [points] is empty.
class KansoHealthChart extends StatelessWidget {
  const KansoHealthChart({
    super.key,
    required this.points,
    this.height = 120,
  });

  final List<KansoHealthPoint> points;
  final double height;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    if (points.length < 2) {
      return SizedBox(
        height: height,
        child: Center(
          child: Text(
            '暂无实测历史采样',
            style: KansoTypography.bodySecondary(t.textTertiary),
          ),
        ),
      );
    }
    return RepaintBoundary(
      child: SizedBox(
        height: height,
        width: double.infinity,
        child: CustomPaint(
          painter: _HealthBandPainter(
            points: points,
            bandColor: t.accentSoft,
            lineColor: t.accent,
            eventColor: t.statusWarn,
          ),
        ),
      ),
    );
  }
}

class _HealthBandPainter extends CustomPainter {
  const _HealthBandPainter({
    required this.points,
    required this.bandColor,
    required this.lineColor,
    required this.eventColor,
  });

  final List<KansoHealthPoint> points;
  final Color bandColor;
  final Color lineColor;
  final Color eventColor;

  @override
  void paint(Canvas canvas, Size size) {
    var maxV = 1.0;
    for (final p in points) {
      if (p.p95Ms > maxV) maxV = p.p95Ms;
    }
    final upper = Path();
    final lower = Path();
    final mid = Path();
    for (var i = 0; i < points.length; i++) {
      final x = (i / (points.length - 1)) * size.width;
      final y95 = size.height - 8 - (points[i].p95Ms / maxV) * (size.height - 16);
      final y50 = size.height - 8 - (points[i].p50Ms / maxV) * (size.height - 16);
      if (i == 0) {
        upper.moveTo(x, y95);
        mid.moveTo(x, y50);
      } else {
        upper.lineTo(x, y95);
        mid.lineTo(x, y50);
      }
    }
    for (var i = points.length - 1; i >= 0; i--) {
      final x = (i / (points.length - 1)) * size.width;
      final y50 = size.height - 8 - (points[i].p50Ms / maxV) * (size.height - 16);
      if (i == points.length - 1) {
        lower.moveTo(x, y50);
      } else {
        lower.lineTo(x, y50);
      }
    }
    final band = Path.from(upper)..extendWithPath(lower, Offset.zero)..close();
    canvas.drawPath(band, Paint()..color = bandColor);
    canvas.drawPath(
      mid,
      Paint()
        ..color = lineColor
        ..strokeWidth = 1.75
        ..style = PaintingStyle.stroke,
    );

    final diamondPaint = Paint()..color = eventColor;
    for (var i = 0; i < points.length; i++) {
      if (!points[i].isEvent) continue;
      final x = (i / (points.length - 1)) * size.width;
      final y = size.height - 8 - (points[i].p50Ms / maxV) * (size.height - 16);
      final d = Path()
        ..moveTo(x, y - 4)
        ..lineTo(x + 4, y)
        ..lineTo(x, y + 4)
        ..lineTo(x - 4, y)
        ..close();
      canvas.drawPath(d, diamondPaint);
    }
  }

  @override
  bool shouldRepaint(covariant _HealthBandPainter oldDelegate) =>
      oldDelegate.points != points || oldDelegate.lineColor != lineColor;
}

/// Phase stage descriptor rendered inside [KansoTimelineWaterfall].
@immutable
class KansoWaterfallStage {
  const KansoWaterfallStage({
    required this.label,
    required this.durationMicros,
    this.isMitm = false,
  });

  final String label;
  final int durationMicros;
  final bool isMitm;
}

/// Stage duration waterfall automatically collapsing absent MITM stages.
class KansoTimelineWaterfall extends StatelessWidget {
  const KansoTimelineWaterfall({
    super.key,
    required this.stages,
  });

  final List<KansoWaterfallStage> stages;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final visible = stages
        .where((s) => !(s.isMitm && s.durationMicros <= 0))
        .toList(growable: false);
    if (visible.isEmpty) {
      return Text(
        '无阶段耗时记录',
        style: KansoTypography.bodySecondary(t.textTertiary),
      );
    }
    final total = visible.fold<int>(
      1,
      (acc, s) => acc + (s.durationMicros > 0 ? s.durationMicros : 0),
    );
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        for (final stage in visible)
          Padding(
            padding: const EdgeInsets.symmetric(vertical: 4),
            child: Row(
              children: <Widget>[
                SizedBox(
                  width: 78,
                  child: Text(
                    stage.label,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: KansoTypography.bodySecondary(t.textSecondary),
                  ),
                ),
                const SizedBox(width: KansoSpacing.s8),
                Expanded(
                  child: LayoutBuilder(
                    builder: (context, constraints) {
                      final frac = (stage.durationMicros / total).clamp(0.03, 1.0);
                      return Align(
                        alignment: Alignment.centerLeft,
                        child: Container(
                          height: 8,
                          width: constraints.maxWidth * frac,
                          decoration: BoxDecoration(
                            color: stage.isMitm ? t.statusWarn : t.accent,
                            borderRadius: BorderRadius.circular(KansoRadii.pill),
                          ),
                        ),
                      );
                    },
                  ),
                ),
                const SizedBox(width: KansoSpacing.s8),
                SizedBox(
                  width: 64,
                  child: Text(
                    stage.durationMicros >= 1000
                        ? '${(stage.durationMicros / 1000).toStringAsFixed(1)} ms'
                        : '${stage.durationMicros} µs',
                    textAlign: TextAlign.right,
                    style: KansoTypography.metricInline(t.textPrimary),
                  ),
                ),
              ],
            ),
          ),
      ],
    );
  }
}
