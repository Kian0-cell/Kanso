import 'package:material_ui/material_ui.dart';

import '../kanso_colors.dart';
import '../kanso_motion.dart';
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
        ..strokeWidth = 1.2
        ..strokeCap = StrokeCap.round
        ..style = PaintingStyle.stroke;
      final y = size.height / 2;
      canvas.drawLine(Offset(2, y), Offset(size.width - 2, y), p);
      canvas.drawCircle(
        Offset(size.width - 2, y),
        2.0,
        Paint()..color = mutedColor.withValues(alpha: 0.9),
      );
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
    final area = Path();
    var lastX = 0.0;
    var lastY = size.height / 2;
    for (var i = 0; i < samples.length; i++) {
      final x = (i / (samples.length - 1)) * size.width;
      final norm = (samples[i] - minV) / span;
      final y = size.height - 2 - norm * (size.height - 5);
      if (i == 0) {
        path.moveTo(x, y);
        area.moveTo(x, size.height);
        area.lineTo(x, y);
      } else {
        final midX = (lastX + x) / 2;
        path.cubicTo(midX, lastY, midX, y, x, y);
        area.cubicTo(midX, lastY, midX, y, x, y);
      }
      lastX = x;
      lastY = y;
    }
    area.lineTo(size.width, size.height);
    area.close();

    canvas.drawPath(
      area,
      Paint()
        ..shader = LinearGradient(
          begin: Alignment.topCenter,
          end: Alignment.bottomCenter,
          colors: <Color>[
            lineColor.withValues(alpha: 0.18),
            lineColor.withValues(alpha: 0.0),
          ],
        ).createShader(Offset.zero & size),
    );
    final paint = Paint()
      ..color = lineColor
      ..strokeWidth = 1.6
      ..style = PaintingStyle.stroke
      ..strokeCap = StrokeCap.round
      ..strokeJoin = StrokeJoin.round;
    canvas.drawPath(path, paint);
    canvas.drawCircle(Offset(lastX, lastY), 2.1, Paint()..color = lineColor);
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

/// Real-time dual-series throughput area chart (`↑ upload` / `↓ download`).
/// Displays a calm flat baseline when no live samples exist (zero fake spikes).
class KansoLiveSpeedChart extends StatelessWidget {
  const KansoLiveSpeedChart({
    super.key,
    required this.uploadSamples,
    required this.downloadSamples,
    this.height = 128,
  });

  final List<double> uploadSamples;
  final List<double> downloadSamples;
  final double height;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    return RepaintBoundary(
      child: SizedBox(
        height: height,
        width: double.infinity,
        child: CustomPaint(
          painter: _LiveSpeedPainter(
            upload: uploadSamples,
            download: downloadSamples,
            upColor: t.chartUpload,
            downColor: t.chartDownload,
            gridColor: t.borderHairline,
            labelColor: t.textTertiary,
          ),
        ),
      ),
    );
  }
}

class _LiveSpeedPainter extends CustomPainter {
  const _LiveSpeedPainter({
    required this.upload,
    required this.download,
    required this.upColor,
    required this.downColor,
    required this.gridColor,
    required this.labelColor,
  });

  final List<double> upload;
  final List<double> download;
  final Color upColor;
  final Color downColor;
  final Color gridColor;
  final Color labelColor;

  @override
  void paint(Canvas canvas, Size size) {
    final gridPaint = Paint()
      ..color = gridColor
      ..strokeWidth = 1.0;

    // 3 dashed horizontal hairline grid guides
    for (var i = 0; i < 3; i++) {
      final y = 10.0 + i * ((size.height - 20.0) / 2);
      const dashW = 4.0;
      const gapW = 4.0;
      var x = 0.0;
      while (x < size.width) {
        final endX = (x + dashW) < size.width ? (x + dashW) : size.width;
        canvas.drawLine(Offset(x, y), Offset(endX, y), gridPaint);
        x += dashW + gapW;
      }
    }

    var peak = 0.0;
    for (final v in upload) {
      if (v > peak) peak = v;
    }
    for (final v in download) {
      if (v > peak) peak = v;
    }

    if (peak <= 0 || (upload.length < 2 && download.length < 2)) {
      final base = Paint()
        ..color = downColor.withValues(alpha: 0.28)
        ..strokeWidth = 1.5
        ..strokeCap = StrokeCap.round;
      final y = size.height - 10;
      canvas.drawLine(Offset(0, y), Offset(size.width, y), base);
      return;
    }

    _drawSeries(canvas, size, upload, peak, upColor, fillOpacity: 0.14);
    _drawSeries(canvas, size, download, peak, downColor, fillOpacity: 0.28);
  }

  void _drawSeries(
    Canvas canvas,
    Size size,
    List<double> data,
    double peak,
    Color color, {
    required double fillOpacity,
  }) {
    if (data.length < 2) return;
    final line = Path();
    final area = Path();
    final plotH = size.height - 20.0;
    var lastX = 0.0;
    var lastY = size.height - 10.0;
    for (var i = 0; i < data.length; i++) {
      final x = (i / (data.length - 1)) * size.width;
      final norm = (data[i] / peak).clamp(0.0, 1.0);
      final y = size.height - 10.0 - norm * plotH;
      if (i == 0) {
        line.moveTo(x, y);
        area.moveTo(x, size.height - 10.0);
        area.lineTo(x, y);
      } else {
        final prevX = ((i - 1) / (data.length - 1)) * size.width;
        final prevNorm = (data[i - 1] / peak).clamp(0.0, 1.0);
        final prevY = size.height - 10.0 - prevNorm * plotH;
        final midX = (prevX + x) / 2;
        line.cubicTo(midX, prevY, midX, y, x, y);
        area.cubicTo(midX, prevY, midX, y, x, y);
      }
      lastX = x;
      lastY = y;
    }
    area.lineTo(size.width, size.height - 10.0);
    area.close();

    final fillPaint = Paint()
      ..shader = LinearGradient(
        begin: Alignment.topCenter,
        end: Alignment.bottomCenter,
        colors: <Color>[
          color.withValues(alpha: fillOpacity),
          color.withValues(alpha: 0.0),
        ],
      ).createShader(Offset.zero & size);
    canvas.drawPath(area, fillPaint);

    final strokePaint = Paint()
      ..color = color
      ..strokeWidth = 2.0
      ..style = PaintingStyle.stroke
      ..strokeCap = StrokeCap.round
      ..strokeJoin = StrokeJoin.round;
    canvas.drawPath(line, strokePaint);

    // Subtle live endpoint halo dot.
    canvas.drawCircle(
      Offset(lastX, lastY),
      5.5,
      Paint()..color = color.withValues(alpha: 0.22),
    );
    canvas.drawCircle(
      Offset(lastX, lastY),
      2.6,
      Paint()..color = color,
    );
  }

  @override
  bool shouldRepaint(covariant _LiveSpeedPainter oldDelegate) =>
      oldDelegate.upload != upload ||
      oldDelegate.download != download ||
      oldDelegate.upColor != upColor ||
      oldDelegate.downColor != downColor;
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
        for (var i = 0; i < visible.length; i++)
          Padding(
            padding: const EdgeInsets.symmetric(vertical: 5),
            child: Row(
              children: <Widget>[
                SizedBox(
                  width: 78,
                  child: Text(
                    visible[i].label,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: KansoTypography.bodySecondary(t.textSecondary),
                  ),
                ),
                const SizedBox(width: KansoSpacing.s8),
                Expanded(
                  child: LayoutBuilder(
                    builder: (context, constraints) {
                      final targetFrac =
                          (visible[i].durationMicros / total).clamp(0.03, 1.0);
                      final disableAnim =
                          MediaQuery.disableAnimationsOf(context);
                      return Container(
                        height: 8,
                        decoration: BoxDecoration(
                          color: t.surfaceSubtle,
                          borderRadius: BorderRadius.circular(KansoRadii.pill),
                        ),
                        child: Align(
                          alignment: Alignment.centerLeft,
                          child: TweenAnimationBuilder<double>(
                            tween: Tween<double>(
                              begin: disableAnim ? targetFrac : 0.0,
                              end: targetFrac,
                            ),
                            duration: disableAnim
                                ? Duration.zero
                                : Duration(milliseconds: 360 + i * 45),
                            curve: KansoMotion.curveEaseOut,
                            builder: (_, v, _) => Container(
                              height: 8,
                              width: constraints.maxWidth * v,
                              decoration: BoxDecoration(
                                color: visible[i].isMitm
                                    ? t.statusWarn
                                    : t.accent,
                                borderRadius:
                                    BorderRadius.circular(KansoRadii.pill),
                              ),
                            ),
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
                    visible[i].durationMicros >= 1000
                        ? '${(visible[i].durationMicros / 1000).toStringAsFixed(1)} ms'
                        : '${visible[i].durationMicros} µs',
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
