import 'package:material_ui/material_ui.dart';

import '../kanso_colors.dart';
import '../kanso_motion.dart';
import '../kanso_spacing.dart';
import '../kanso_typography.dart';

/// Compact 24h / real-time Sparkline (`evilcharts.com` inspired) with dual-pass
/// neon glow curve, optional interactive hover crosshair + floating value pill.
/// Shows a crisp muted baseline when [samples] is empty (zero fake curves).
class KansoSparkline extends StatefulWidget {
  const KansoSparkline({
    super.key,
    required this.samples,
    this.width = 48,
    this.height = 18,
    this.color,
    this.interactive = false,
    this.formatValue,
  });

  final List<double> samples;
  final double width;
  final double height;
  final Color? color;
  final bool interactive;
  final String Function(double value)? formatValue;

  @override
  State<KansoSparkline> createState() => _KansoSparklineState();
}

class _KansoSparklineState extends State<KansoSparkline> {
  double? _hoverNormX;
  double _lastWidth = 120.0;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final lineColor = widget.color ?? t.accent;
    final hasData = widget.samples.length >= 2;

    if (!widget.interactive) {
      return RepaintBoundary(
        child: CustomPaint(
          size: Size(widget.width, widget.height),
          painter: _SparklinePainter(
            samples: widget.samples,
            lineColor: lineColor,
            mutedColor: t.borderHairline,
          ),
        ),
      );
    }

    int? hoverIdx;
    if (hasData && _hoverNormX != null) {
      hoverIdx = (_hoverNormX! * (widget.samples.length - 1))
          .round()
          .clamp(0, widget.samples.length - 1);
    }

    return MouseRegion(
      onHover: (e) {
        if (!hasData) return;
        final box = context.findRenderObject() as RenderBox?;
        final w = (box != null && box.hasSize && box.size.width > 0)
            ? box.size.width
            : _lastWidth;
        _lastWidth = w;
        setState(() {
          _hoverNormX = (e.localPosition.dx / w).clamp(0.0, 1.0);
        });
      },
      onExit: (_) {
        if (_hoverNormX != null) {
          setState(() => _hoverNormX = null);
        }
      },
      child: SizedBox(
        width: widget.width,
        height: widget.height,
        child: Stack(
          clipBehavior: Clip.none,
          children: <Widget>[
            Positioned.fill(
              child: RepaintBoundary(
                child: CustomPaint(
                  painter: _SparklinePainter(
                    samples: widget.samples,
                    lineColor: lineColor,
                    mutedColor: t.borderHairline,
                    hoverNormX: _hoverNormX,
                  ),
                ),
              ),
            ),
            if (hoverIdx != null)
              Positioned(
                top: -22,
                left: (_hoverNormX! * _lastWidth - 36)
                    .clamp(0.0, (_lastWidth - 78).clamp(0.0, _lastWidth)),
                child: IgnorePointer(
                  child: Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 6,
                      vertical: 2,
                    ),
                    decoration: BoxDecoration(
                      color: t.surfaceElevated.withValues(alpha: 0.94),
                      borderRadius: BorderRadius.circular(KansoRadii.inner),
                      border: Border.all(
                        color: lineColor.withValues(alpha: 0.45),
                        width: 0.8,
                      ),
                    ),
                    child: Text(
                      widget.formatValue != null
                          ? widget.formatValue!(widget.samples[hoverIdx])
                          : widget.samples[hoverIdx].toStringAsFixed(0),
                      style: KansoTypography.badgeMicro(lineColor)
                          .copyWith(fontSize: 10),
                    ),
                  ),
                ),
              ),
          ],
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
    this.hoverNormX,
  });

  final List<double> samples;
  final Color lineColor;
  final Color mutedColor;
  final double? hoverNormX;

  @override
  void paint(Canvas canvas, Size size) {
    // EvilCharts signature subtle dotted background grid
    final dotPaint = Paint()..color = mutedColor.withValues(alpha: 0.42);
    for (var dx = 6.0; dx < size.width; dx += 12.0) {
      for (var dy = 6.0; dy < size.height; dy += 12.0) {
        canvas.drawCircle(Offset(dx, dy), 0.75, dotPaint);
      }
    }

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

    // EvilCharts Clipped-Area Hover: when hovering, illuminate `0..hoverX` at full
    // neon vibrancy and dim the trailing `hoverX..width` region for crisp scrubbing.
    if (hoverNormX != null) {
      final idx =
          (hoverNormX! * (samples.length - 1)).round().clamp(0, samples.length - 1);
      final hx = (idx / (samples.length - 1)) * size.width;
      final norm = (samples[idx] - minV) / span;
      final hy = size.height - 2 - norm * (size.height - 5);

      // Left active clipped region (full neon)
      canvas.save();
      canvas.clipRect(Rect.fromLTWH(0, 0, hx, size.height));
      _paintCurve(canvas, size, path, area, lineColor, 1.0);
      canvas.restore();

      // Right trailing clipped region (dimmed)
      canvas.save();
      canvas.clipRect(Rect.fromLTWH(hx, 0, size.width - hx, size.height));
      _paintCurve(canvas, size, path, area, lineColor, 0.28);
      canvas.restore();

      // Vertical dashed scrub hairline + glowing beacon
      const dash = 3.0;
      const gap = 3.0;
      var sy = 0.0;
      final scrubPaint = Paint()
        ..color = lineColor.withValues(alpha: 0.65)
        ..strokeWidth = 1.0;
      while (sy < size.height) {
        canvas.drawLine(
          Offset(hx, sy),
          Offset(hx, (sy + dash).clamp(0.0, size.height)),
          scrubPaint,
        );
        sy += dash + gap;
      }
      canvas.drawCircle(
        Offset(hx, hy),
        7.0,
        Paint()
          ..color = lineColor.withValues(alpha: 0.45)
          ..maskFilter = const MaskFilter.blur(BlurStyle.normal, 4.0),
      );
      canvas.drawCircle(Offset(hx, hy), 3.2, Paint()..color = lineColor);
    } else {
      _paintCurve(canvas, size, path, area, lineColor, 1.0);
      canvas.drawCircle(
        Offset(lastX, lastY),
        6.5,
        Paint()
          ..color = lineColor.withValues(alpha: 0.45)
          ..maskFilter = const MaskFilter.blur(BlurStyle.normal, 4.0),
      );
      canvas.drawCircle(Offset(lastX, lastY), 2.8, Paint()..color = lineColor);
    }
  }

  void _paintCurve(
    Canvas canvas,
    Size size,
    Path path,
    Path area,
    Color color,
    double intensity,
  ) {
    canvas.drawPath(
      area,
      Paint()
        ..shader = LinearGradient(
          begin: Alignment.topCenter,
          end: Alignment.bottomCenter,
          colors: <Color>[
            color.withValues(alpha: 0.36 * intensity),
            color.withValues(alpha: 0.08 * intensity),
            color.withValues(alpha: 0.0),
          ],
          stops: const <double>[0.0, 0.55, 1.0],
        ).createShader(Offset.zero & size),
    );
    canvas.drawPath(
      path,
      Paint()
        ..color = color.withValues(alpha: 0.55 * intensity)
        ..strokeWidth = 4.5
        ..maskFilter = const MaskFilter.blur(BlurStyle.normal, 5.0)
        ..style = PaintingStyle.stroke
        ..strokeCap = StrokeCap.round
        ..strokeJoin = StrokeJoin.round,
    );
    canvas.drawPath(
      path,
      Paint()
        ..color = color.withValues(alpha: intensity)
        ..strokeWidth = 2.0
        ..style = PaintingStyle.stroke
        ..strokeCap = StrokeCap.round
        ..strokeJoin = StrokeJoin.round,
    );
  }

  @override
  bool shouldRepaint(covariant _SparklinePainter oldDelegate) =>
      oldDelegate.samples != samples ||
      oldDelegate.lineColor != lineColor ||
      oldDelegate.mutedColor != mutedColor ||
      oldDelegate.hoverNormX != hoverNormX;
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

/// Real-time dual-series throughput area chart (`evilcharts.com` inspired)
/// with neon-glow area curves, interactive hover crosshair, and floating value tooltip.
/// Displays a calm flat baseline when no live samples exist (zero fake spikes).
class KansoLiveSpeedChart extends StatefulWidget {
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
  State<KansoLiveSpeedChart> createState() => _KansoLiveSpeedChartState();
}

class _KansoLiveSpeedChartState extends State<KansoLiveSpeedChart> {
  double? _hoverNormX;
  double _lastWidth = 240.0;

  String _fmtRate(double bytesPerSec) {
    if (bytesPerSec <= 0) return '0 bps';
    final bits = bytesPerSec * 8;
    if (bits < 1000) return '${bits.toStringAsFixed(0)} bps';
    final kbps = bits / 1000;
    if (kbps < 1000) return '${kbps.toStringAsFixed(1)} Kbps';
    final mbps = kbps / 1000;
    if (mbps < 1000) return '${mbps.toStringAsFixed(1)} Mbps';
    final gbps = mbps / 1000;
    return '${gbps.toStringAsFixed(2)} Gbps';
  }

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final up = widget.uploadSamples;
    final down = widget.downloadSamples;
    final hasData = up.length >= 2 || down.length >= 2;

    int? hoverUpIdx;
    int? hoverDownIdx;
    if (hasData && _hoverNormX != null) {
      if (up.length >= 2) {
        hoverUpIdx = (_hoverNormX! * (up.length - 1)).round().clamp(0, up.length - 1);
      }
      if (down.length >= 2) {
        hoverDownIdx =
            (_hoverNormX! * (down.length - 1)).round().clamp(0, down.length - 1);
      }
    }

    return MouseRegion(
      onHover: (e) {
        if (!hasData) return;
        final box = context.findRenderObject() as RenderBox?;
        final w = (box != null && box.hasSize && box.size.width > 0)
            ? box.size.width
            : _lastWidth;
        _lastWidth = w;
        setState(() {
          _hoverNormX = (e.localPosition.dx / w).clamp(0.0, 1.0);
        });
      },
      onExit: (_) {
        if (_hoverNormX != null) {
          setState(() => _hoverNormX = null);
        }
      },
      child: SizedBox(
        height: widget.height,
        width: double.infinity,
        child: Stack(
          clipBehavior: Clip.none,
          children: <Widget>[
            Positioned.fill(
              child: RepaintBoundary(
                child: CustomPaint(
                  painter: _LiveSpeedPainter(
                    upload: up,
                    download: down,
                    upColor: t.chartUpload,
                    downColor: t.chartDownload,
                    gridColor: t.borderHairline,
                    labelColor: t.textTertiary,
                    hoverNormX: _hoverNormX,
                  ),
                ),
              ),
            ),
            if (_hoverNormX != null &&
                (hoverUpIdx != null || hoverDownIdx != null))
              Positioned(
                top: 2,
                left: (_hoverNormX! * _lastWidth - 68)
                    .clamp(4.0, (_lastWidth - 144).clamp(4.0, _lastWidth)),
                child: IgnorePointer(
                  child: Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 8,
                      vertical: 4,
                    ),
                    decoration: BoxDecoration(
                      color: t.surfaceElevated.withValues(alpha: 0.94),
                      borderRadius: BorderRadius.circular(KansoRadii.inner),
                      border: Border.all(
                        color: t.glassRim,
                        width: 0.8,
                      ),
                      boxShadow: <BoxShadow>[
                        BoxShadow(
                          color: KansoColors.clearGlassScrim
                              .withValues(alpha: t.isDark ? 0.35 : 0.10),
                          blurRadius: 10,
                          offset: const Offset(0, 3),
                        ),
                      ],
                    ),
                    child: Row(
                      mainAxisSize: MainAxisSize.min,
                      children: <Widget>[
                        if (hoverDownIdx != null) ...<Widget>[
                          Text(
                            '↓ ${_fmtRate(down[hoverDownIdx])}',
                            style: KansoTypography.badgeMicro(t.chartDownload)
                                .copyWith(fontSize: 10.5),
                          ),
                        ],
                        if (hoverDownIdx != null && hoverUpIdx != null)
                          const SizedBox(width: 6),
                        if (hoverUpIdx != null)
                          Text(
                            '↑ ${_fmtRate(up[hoverUpIdx])}',
                            style: KansoTypography.badgeMicro(t.chartUpload)
                                .copyWith(fontSize: 10.5),
                          ),
                      ],
                    ),
                  ),
                ),
              ),
          ],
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
    this.hoverNormX,
  });

  final List<double> upload;
  final List<double> download;
  final Color upColor;
  final Color downColor;
  final Color gridColor;
  final Color labelColor;
  final double? hoverNormX;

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

    _drawSeries(canvas, size, upload, peak, upColor, fillOpacity: 0.16);
    _drawSeries(canvas, size, download, peak, downColor, fillOpacity: 0.30);

    // Interactive vertical crosshair guide on hover
    if (hoverNormX != null) {
      final hx = hoverNormX! * size.width;
      canvas.drawLine(
        Offset(hx, 8),
        Offset(hx, size.height - 8),
        Paint()
          ..color = labelColor.withValues(alpha: 0.45)
          ..strokeWidth = 1.0,
      );
      _drawHoverDot(canvas, size, upload, peak, upColor, hoverNormX!);
      _drawHoverDot(canvas, size, download, peak, downColor, hoverNormX!);
    }
  }

  void _drawHoverDot(
    Canvas canvas,
    Size size,
    List<double> data,
    double peak,
    Color color,
    double normX,
  ) {
    if (data.length < 2) return;
    final idx = (normX * (data.length - 1)).round().clamp(0, data.length - 1);
    final x = (idx / (data.length - 1)) * size.width;
    final plotH = size.height - 20.0;
    final norm = (data[idx] / peak).clamp(0.0, 1.0);
    final y = size.height - 10.0 - norm * plotH;
    canvas.drawCircle(
      Offset(x, y),
      6.0,
      Paint()..color = color.withValues(alpha: 0.25),
    );
    canvas.drawCircle(
      Offset(x, y),
      3.0,
      Paint()..color = color,
    );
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

    // EvilCharts Gaussian neon bloom pass
    canvas.drawPath(
      line,
      Paint()
        ..color = color.withValues(alpha: 0.52)
        ..strokeWidth = 5.0
        ..maskFilter = const MaskFilter.blur(BlurStyle.normal, 5.5)
        ..style = PaintingStyle.stroke
        ..strokeCap = StrokeCap.round
        ..strokeJoin = StrokeJoin.round,
    );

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
      6.0,
      Paint()..color = color.withValues(alpha: 0.24),
    );
    canvas.drawCircle(
      Offset(lastX, lastY),
      2.8,
      Paint()..color = color,
    );
  }

  @override
  bool shouldRepaint(covariant _LiveSpeedPainter oldDelegate) =>
      oldDelegate.upload != upload ||
      oldDelegate.download != download ||
      oldDelegate.upColor != upColor ||
      oldDelegate.downColor != downColor ||
      oldDelegate.hoverNormX != hoverNormX;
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

/// Single time-bucket data point for [KansoEvilBarChart].
@immutable
class KansoEvilBarPoint {
  const KansoEvilBarPoint({
    required this.label,
    required this.download,
    required this.upload,
  });

  final String label;
  final double download;
  final double upload;

  double get total => download + upload;
}

/// EvilCharts-style Dual-Series Hatched & Glowing Bar Chart (`evilcharts.com`):
/// - Dotted background canvas + horizontal dashed hairlines + Y-axis & X-axis labels
/// - Side-by-side Download & Upload 45° diagonal hatched gradient bars
/// - Bright glowing top cap + GPU Gaussian neon bloom on hovered time slot
/// - Top legend (`↓ 下载` / `↑ 上传`) + rich floating tooltip showing exact date/hour, down, up & total
class KansoEvilBarChart extends StatefulWidget {
  const KansoEvilBarChart({
    super.key,
    required this.points,
    required this.formatValue,
    this.height = 196,
    this.downloadColor,
    this.uploadColor,
  });

  final List<KansoEvilBarPoint> points;
  final String Function(double value) formatValue;
  final double height;
  final Color? downloadColor;
  final Color? uploadColor;

  @override
  State<KansoEvilBarChart> createState() => _KansoEvilBarChartState();
}

class _KansoEvilBarChartState extends State<KansoEvilBarChart> {
  int? _hoveredIndex;
  double _lastWidth = 360.0;

  static const double _leftAxisW = 54.0;
  static const double _rightPad = 8.0;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final disableAnim = MediaQuery.disableAnimationsOf(context);
    final downColor = widget.downloadColor ?? t.chartDownload;
    final upColor = widget.uploadColor ?? t.chartUpload;
    final count = widget.points.length;

    var maxSeries = 0.0;
    for (final p in widget.points) {
      if (p.download > maxSeries) maxSeries = p.download;
      if (p.upload > maxSeries) maxSeries = p.upload;
    }

    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        // Top-right EvilCharts legend
        Row(
          mainAxisAlignment: MainAxisAlignment.end,
          children: <Widget>[
            _ChartLegendPill(color: downColor, label: '下载 ↓'),
            const SizedBox(width: 10),
            _ChartLegendPill(color: upColor, label: '上传 ↑'),
          ],
        ),
        const SizedBox(height: 6),
        MouseRegion(
          onHover: (e) {
            if (count == 0) return;
            final box = context.findRenderObject() as RenderBox?;
            final w = (box != null && box.hasSize && box.size.width > 0)
                ? box.size.width
                : _lastWidth;
            _lastWidth = w;
            final plotW = (w - _leftAxisW - _rightPad).clamp(1.0, w);
            final relX = (e.localPosition.dx - _leftAxisW).clamp(0.0, plotW - 0.01);
            final idx = ((relX / plotW) * count).floor().clamp(0, count - 1);
            if (idx != _hoveredIndex) {
              setState(() => _hoveredIndex = idx);
            }
          },
          onExit: (_) {
            if (_hoveredIndex != null) {
              setState(() => _hoveredIndex = null);
            }
          },
          child: SizedBox(
            height: widget.height - 24,
            width: double.infinity,
            child: TweenAnimationBuilder<double>(
              key: ValueKey<String>(
                '${count}_${count > 0 ? widget.points.first.label : ''}_${count > 0 ? widget.points.last.label : ''}',
              ),
              tween: Tween<double>(begin: disableAnim ? 1.0 : 0.0, end: 1.0),
              duration: disableAnim
                  ? Duration.zero
                  : const Duration(milliseconds: 620),
              curve: const Cubic(0.16, 1.0, 0.3, 1.0),
              builder: (context, progress, _) {
                final hoveredPt = (_hoveredIndex != null &&
                        _hoveredIndex! >= 0 &&
                        _hoveredIndex! < count)
                    ? widget.points[_hoveredIndex!]
                    : null;
                final plotW = (_lastWidth - _leftAxisW - _rightPad).clamp(1.0, _lastWidth);
                final tooltipLeft = _hoveredIndex != null && count > 0
                    ? (_leftAxisW +
                            ((_hoveredIndex! + 0.5) / count) * plotW -
                            74)
                        .clamp(
                          _leftAxisW,
                          (_lastWidth - 156).clamp(_leftAxisW, _lastWidth),
                        )
                    : _leftAxisW;

                return Stack(
                  clipBehavior: Clip.none,
                  children: <Widget>[
                    Positioned.fill(
                      child: RepaintBoundary(
                        child: CustomPaint(
                          painter: _EvilDualBarPainter(
                            points: widget.points,
                            maxValue: maxSeries > 0 ? maxSeries : 1.0,
                            progress: progress,
                            hoveredIndex: _hoveredIndex,
                            downColor: downColor,
                            upColor: upColor,
                            gridColor: t.borderHairline,
                            labelColor: t.textTertiary,
                            isDark: t.isDark,
                            leftAxisW: _leftAxisW,
                            rightPad: _rightPad,
                            formatValue: widget.formatValue,
                          ),
                        ),
                      ),
                    ),
                    if (hoveredPt != null)
                      Positioned(
                        top: 0,
                        left: tooltipLeft,
                        child: IgnorePointer(
                          child: Container(
                            width: 148,
                            padding: const EdgeInsets.symmetric(
                              horizontal: 10,
                              vertical: 7,
                            ),
                            decoration: BoxDecoration(
                              color: t.surfaceElevated.withValues(alpha: 0.96),
                              borderRadius:
                                  BorderRadius.circular(KansoRadii.inner),
                              border: Border.all(
                                color: t.glassRim,
                                width: 0.9,
                              ),
                              boxShadow: <BoxShadow>[
                                BoxShadow(
                                  color: KansoColors.clearGlassScrim
                                      .withValues(alpha: t.isDark ? 0.45 : 0.14),
                                  blurRadius: 14,
                                  offset: const Offset(0, 4),
                                ),
                              ],
                            ),
                            child: Column(
                              mainAxisSize: MainAxisSize.min,
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: <Widget>[
                                Text(
                                  hoveredPt.label,
                                  style: KansoTypography.badgeMicro(
                                    t.textPrimary,
                                  ).copyWith(
                                    fontSize: 11,
                                    fontWeight: FontWeight.w700,
                                  ),
                                ),
                                const SizedBox(height: 4),
                                Row(
                                  mainAxisAlignment:
                                      MainAxisAlignment.spaceBetween,
                                  children: <Widget>[
                                    Text(
                                      '↓ 下载',
                                      style: KansoTypography.badgeMicro(
                                        downColor,
                                      ).copyWith(fontSize: 10.5),
                                    ),
                                    Text(
                                      widget.formatValue(hoveredPt.download),
                                      style: KansoTypography.codeMono(
                                        t.textPrimary,
                                      ).copyWith(
                                        fontSize: 10.5,
                                        fontWeight: FontWeight.w600,
                                      ),
                                    ),
                                  ],
                                ),
                                const SizedBox(height: 2),
                                Row(
                                  mainAxisAlignment:
                                      MainAxisAlignment.spaceBetween,
                                  children: <Widget>[
                                    Text(
                                      '↑ 上传',
                                      style: KansoTypography.badgeMicro(
                                        upColor,
                                      ).copyWith(fontSize: 10.5),
                                    ),
                                    Text(
                                      widget.formatValue(hoveredPt.upload),
                                      style: KansoTypography.codeMono(
                                        t.textPrimary,
                                      ).copyWith(
                                        fontSize: 10.5,
                                        fontWeight: FontWeight.w600,
                                      ),
                                    ),
                                  ],
                                ),
                              ],
                            ),
                          ),
                        ),
                      ),
                  ],
                );
              },
            ),
          ),
        ),
      ],
    );
  }
}

class _ChartLegendPill extends StatelessWidget {
  const _ChartLegendPill({
    required this.color,
    required this.label,
  });

  final Color color;
  final String label;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: <Widget>[
        Container(
          width: 7,
          height: 7,
          decoration: BoxDecoration(
            color: color,
            shape: BoxShape.circle,
            boxShadow: <BoxShadow>[
              BoxShadow(
                color: color.withValues(alpha: 0.5),
                blurRadius: 5,
              ),
            ],
          ),
        ),
        const SizedBox(width: 5),
        Text(
          label,
          style: KansoTypography.badgeMicro(t.textSecondary)
              .copyWith(fontSize: 11),
        ),
      ],
    );
  }
}

class _EvilDualBarPainter extends CustomPainter {
  const _EvilDualBarPainter({
    required this.points,
    required this.maxValue,
    required this.progress,
    required this.hoveredIndex,
    required this.downColor,
    required this.upColor,
    required this.gridColor,
    required this.labelColor,
    required this.isDark,
    required this.leftAxisW,
    required this.rightPad,
    required this.formatValue,
  });

  final List<KansoEvilBarPoint> points;
  final double maxValue;
  final double progress;
  final int? hoveredIndex;
  final Color downColor;
  final Color upColor;
  final Color gridColor;
  final Color labelColor;
  final bool isDark;
  final double leftAxisW;
  final double rightPad;
  final String Function(double value) formatValue;

  @override
  void paint(Canvas canvas, Size size) {
    const topPad = 12.0;
    const bottomAxisH = 22.0;
    final plotLeft = leftAxisW;
    final plotRight = size.width - rightPad;
    final plotW = (plotRight - plotLeft).clamp(1.0, size.width);
    final plotBottom = size.height - bottomAxisH;
    final plotH = (plotBottom - topPad).clamp(1.0, size.height);

    // 1. Subtle EvilCharts dotted background grid inside plot area
    final dotPaint = Paint()..color = gridColor.withValues(alpha: 0.34);
    for (var x = plotLeft + 8; x < plotRight; x += 14.0) {
      for (var y = topPad + 6; y < plotBottom - 4; y += 14.0) {
        canvas.drawCircle(Offset(x, y), 0.75, dotPaint);
      }
    }

    // 2. Horizontal dashed hairlines + left Y-axis value labels
    final linePaint = Paint()
      ..color = gridColor.withValues(alpha: 0.55)
      ..strokeWidth = 0.8;
    final yTicks = <double>[1.0, 0.5, 0.0];
    for (final frac in yTicks) {
      final y = plotBottom - frac * plotH;
      var x = plotLeft;
      while (x < plotRight) {
        canvas.drawLine(
          Offset(x, y),
          Offset((x + 4.0).clamp(plotLeft, plotRight), y),
          linePaint,
        );
        x += 8.0;
      }
      final labelStr = frac == 0.0 ? '0' : formatValue(maxValue * frac);
      final tp = TextPainter(
        text: TextSpan(
          text: labelStr,
          style: KansoTypography.codeMono(labelColor).copyWith(fontSize: 9.5),
        ),
        textDirection: TextDirection.ltr,
      )..layout(maxWidth: leftAxisW - 6);
      tp.paint(canvas, Offset(leftAxisW - tp.width - 6, y - tp.height / 2));
    }

    if (points.isEmpty) return;
    final n = points.length;
    final slotW = plotW / n;
    final pairGap = n > 16 ? 1.5 : 3.0;
    final barW = ((slotW * 0.74 - pairGap) / 2).clamp(3.0, 14.0);

    // Determine clean X-axis label stride so labels never collide
    final maxLabels = (plotW / 48).floor().clamp(2, 8);
    final stride = (n / maxLabels).ceil().clamp(1, n);

    for (var i = 0; i < n; i++) {
      final pt = points[i];
      final slotCenter = plotLeft + (i + 0.5) * slotW;
      final isHovered = hoveredIndex == i;
      final dimmed = hoveredIndex != null && !isHovered;
      final alphaMul = dimmed ? 0.34 : 1.0;

      // Subtle vertical column highlight band on hovered slot
      if (isHovered) {
        canvas.drawRRect(
          RRect.fromRectAndRadius(
            Rect.fromLTWH(
              plotLeft + i * slotW + 1,
              topPad,
              (slotW - 2).clamp(2.0, slotW),
              plotH,
            ),
            const Radius.circular(6),
          ),
          Paint()
            ..color = downColor.withValues(alpha: isDark ? 0.08 : 0.055),
        );
      }

      // Draw Download bar (left of pair) & Upload bar (right of pair)
      final downLeft = slotCenter - pairGap / 2 - barW;
      final upLeft = slotCenter + pairGap / 2;
      final barProgress = n <= 1
          ? progress
          : ((progress * 1.48) - (i / (n - 1)) * 0.48).clamp(0.0, 1.0);
      final easedBarP = Curves.easeOutCubic.transform(barProgress);

      _drawBar(
        canvas,
        left: downLeft,
        width: barW,
        value: pt.download,
        plotBottom: plotBottom,
        plotH: plotH,
        color: downColor,
        alphaMul: alphaMul,
        isHovered: isHovered,
        barProgress: easedBarP,
      );
      _drawBar(
        canvas,
        left: upLeft,
        width: barW,
        value: pt.upload,
        plotBottom: plotBottom,
        plotH: plotH,
        color: upColor,
        alphaMul: alphaMul,
        isHovered: isHovered,
        barProgress: easedBarP,
      );

      // X-axis date / hour label
      if (i % stride == 0 || i == n - 1) {
        final tp = TextPainter(
          text: TextSpan(
            text: pt.label,
            style: KansoTypography.codeMono(
              isHovered ? downColor : labelColor,
            ).copyWith(
              fontSize: 9.5,
              fontWeight: isHovered ? FontWeight.w700 : FontWeight.w500,
            ),
          ),
          textDirection: TextDirection.ltr,
        )..layout();
        final lx = (slotCenter - tp.width / 2)
            .clamp(plotLeft, plotRight - tp.width);
        tp.paint(canvas, Offset(lx, plotBottom + 5));
      }
    }
  }

  void _drawBar(
    Canvas canvas, {
    required double left,
    required double width,
    required double value,
    required double plotBottom,
    required double plotH,
    required Color color,
    required double alphaMul,
    required bool isHovered,
    required double barProgress,
  }) {
    if (value <= 0) {
      // Quiet 2px baseline stub so empty hours/days stay aligned cleanly
      canvas.drawRRect(
        RRect.fromRectAndRadius(
          Rect.fromLTWH(left, plotBottom - 2, width, 2),
          const Radius.circular(1),
        ),
        Paint()..color = gridColor.withValues(alpha: 0.32 * alphaMul),
      );
      return;
    }

    final norm = (value / maxValue).clamp(0.03, 1.0);
    final h = (norm * plotH * barProgress).clamp(2.5, plotH);
    final top = plotBottom - h;
    final rect = Rect.fromLTWH(left, top, width, h);
    final rrect = RRect.fromRectAndCorners(
      rect,
      topLeft: const Radius.circular(4),
      topRight: const Radius.circular(4),
      bottomLeft: const Radius.circular(1.5),
      bottomRight: const Radius.circular(1.5),
    );

    if (isHovered || alphaMul >= 0.99) {
      canvas.drawRRect(
        rrect,
        Paint()
          ..color = color.withValues(
            alpha: isHovered ? 0.50 : (isDark ? 0.16 : 0.08),
          )
          ..maskFilter = MaskFilter.blur(
            BlurStyle.normal,
            isHovered ? 7.0 : 3.5,
          ),
      );
    }

    canvas.drawRRect(
      rrect,
      Paint()
        ..shader = LinearGradient(
          begin: Alignment.topCenter,
          end: Alignment.bottomCenter,
          colors: <Color>[
            color.withValues(alpha: 0.94 * alphaMul),
            color.withValues(alpha: 0.36 * alphaMul),
          ],
        ).createShader(rect),
    );

    // EvilCharts 45° diagonal hatched stripe overlay
    canvas.save();
    canvas.clipRRect(rrect);
    final hatchPaint = Paint()
      ..color = (isDark ? KansoColors.darkTextPrimary : KansoColors.lightSurface)
          .withValues(alpha: (isHovered ? 0.24 : 0.13) * alphaMul)
      ..strokeWidth = 1.0;
    for (var d = -h; d < width + h; d += 5.5) {
      canvas.drawLine(
        Offset(left + d, top),
        Offset(left + d - h * 0.65, plotBottom),
        hatchPaint,
      );
    }
    canvas.restore();

    // Bright luminous top cap
    canvas.drawRRect(
      RRect.fromRectAndCorners(
        Rect.fromLTWH(left, top, width, 2.0),
        topLeft: const Radius.circular(4),
        topRight: const Radius.circular(4),
      ),
      Paint()
        ..color = (isHovered ? KansoColors.darkTextPrimary : color)
            .withValues(alpha: 0.95 * alphaMul),
    );
  }

  @override
  bool shouldRepaint(covariant _EvilDualBarPainter oldDelegate) =>
      oldDelegate.points != points ||
      oldDelegate.maxValue != maxValue ||
      oldDelegate.progress != progress ||
      oldDelegate.hoveredIndex != hoveredIndex ||
      oldDelegate.downColor != downColor ||
      oldDelegate.upColor != upColor;
}
