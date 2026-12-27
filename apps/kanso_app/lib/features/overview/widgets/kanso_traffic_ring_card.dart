import 'dart:math' as math;

import 'package:material_ui/material_ui.dart';

import '../../../design/kanso_design.dart';
import '../../../state/kanso_models.dart';

enum _TrafficRingRange { today, week, all }

@immutable
class _DonutSegment {
  const _DonutSegment({
    required this.label,
    required this.bytes,
    required this.color,
  });

  final String label;
  final int bytes;
  final Color color;
}

/// EvilCharts-style segmented donut card (`revenue-mix-pie-chart` aesthetic):
/// - Thick `13px` rounded-cap segmented arcs with crisp angular gaps
/// - Subtle concentric inner hairline ring framing the bold center total readout
/// - Right-hand legend with `10×10` rounded-square color swatches + interactive hover highlight
/// - Configurable in Settings between `上传 / 下载`, `代理 / 直连`, and `全维 4 段`
class KansoTrafficRingCard extends StatefulWidget {
  const KansoTrafficRingCard({
    super.key,
    required this.state,
    required this.onOpenRanking,
  });

  final KansoAppState state;
  final VoidCallback onOpenRanking;

  @override
  State<KansoTrafficRingCard> createState() => _KansoTrafficRingCardState();
}

class _KansoTrafficRingCardState extends State<KansoTrafficRingCard> {
  _TrafficRingRange _range = _TrafficRingRange.today;
  int? _hoveredIndex;

  ({
    int totalBytes,
    int downBytes,
    int upBytes,
    int proxyBytes,
    int directBytes,
    int proxyDown,
    int proxyUp,
    int directDown,
    int directUp,
  }) _computeBreakdown() {
    final s = widget.state;
    final now = DateTime.now();
    final cutoff = switch (_range) {
      _TrafficRingRange.today => DateTime(now.year, now.month, now.day),
      _TrafficRingRange.week => now.subtract(const Duration(days: 7)),
      _TrafficRingRange.all => DateTime.fromMillisecondsSinceEpoch(0),
    };
    final cutoffMs = cutoff.millisecondsSinceEpoch;
    final cutoffHour = cutoffMs ~/ 3600000;

    // 1. Sample proxy/direct + up/down split from recent timeline & active connections.
    var sProxyDown = 0;
    var sProxyUp = 0;
    var sDirectDown = 0;
    var sDirectUp = 0;
    for (final ev in s.timelineEvents) {
      if (ev.tsUnixMs > 0 && ev.tsUnixMs < cutoffMs) continue;
      final outUpper = ev.outboundLabel.toUpperCase();
      final actUpper = ev.action.toUpperCase();
      final isDirect = outUpper == 'DIRECT' ||
          outUpper == 'REJECT' ||
          actUpper == 'DIRECT' ||
          actUpper == 'REJECT';
      if (isDirect) {
        sDirectDown += ev.bytesDown;
        sDirectUp += ev.bytesUp;
      } else {
        sProxyDown += ev.bytesDown;
        sProxyUp += ev.bytesUp;
      }
    }
    for (final c in s.activeConnList) {
      final outUpper = c.outboundLabel.toUpperCase();
      final actUpper = c.action.toUpperCase();
      final isDirect = outUpper == 'DIRECT' ||
          outUpper == 'REJECT' ||
          actUpper == 'DIRECT' ||
          actUpper == 'REJECT';
      if (isDirect) {
        sDirectDown += c.bytesDown;
        sDirectUp += c.bytesUp;
      } else {
        sProxyDown += c.bytesDown;
        sProxyUp += c.bytesUp;
      }
    }
    final sampleDown = sProxyDown + sDirectDown;
    final sampleUp = sProxyUp + sDirectUp;
    final sampleTotal = sampleDown + sampleUp;

    // 2. Real per-hour bucket totals for exact range.
    var bucketDown = 0;
    var bucketUp = 0;
    for (final h in s.hourlyBuckets) {
      if (_range != _TrafficRingRange.all && h.hourBucket < cutoffHour) {
        continue;
      }
      bucketDown += h.bytesDown;
      bucketUp += h.bytesUp;
    }

    final int trueDown;
    final int trueUp;
    if (_range == _TrafficRingRange.all) {
      trueDown = s.totalDownBytes > bucketDown ? s.totalDownBytes : bucketDown;
      trueUp = s.totalUpBytes > bucketUp ? s.totalUpBytes : bucketUp;
    } else {
      trueDown = bucketDown > sampleDown ? bucketDown : sampleDown;
      trueUp = bucketUp > sampleUp ? bucketUp : sampleUp;
    }
    final trueTotal = trueDown + trueUp;
    if (trueTotal <= 0) {
      return (
        totalBytes: 0,
        downBytes: 0,
        upBytes: 0,
        proxyBytes: 0,
        directBytes: 0,
        proxyDown: 0,
        proxyUp: 0,
        directDown: 0,
        directUp: 0,
      );
    }

    final double proxyDownRatio = sampleDown > 0
        ? (sProxyDown / sampleDown).clamp(0.0, 1.0)
        : (sampleTotal > 0
            ? ((sProxyDown + sProxyUp) / sampleTotal).clamp(0.0, 1.0)
            : 1.0);
    final double proxyUpRatio = sampleUp > 0
        ? (sProxyUp / sampleUp).clamp(0.0, 1.0)
        : proxyDownRatio;

    final proxyDown = (trueDown * proxyDownRatio).round();
    final directDown = (trueDown - proxyDown).clamp(0, trueDown);
    final proxyUp = (trueUp * proxyUpRatio).round();
    final directUp = (trueUp - proxyUp).clamp(0, trueUp);
    final proxyBytes = proxyDown + proxyUp;
    final directBytes = directDown + directUp;

    return (
      totalBytes: trueTotal,
      downBytes: trueDown,
      upBytes: trueUp,
      proxyBytes: proxyBytes,
      directBytes: directBytes,
      proxyDown: proxyDown,
      proxyUp: proxyUp,
      directDown: directDown,
      directUp: directUp,
    );
  }

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final disableAnim = MediaQuery.disableAnimationsOf(context);
    final mode = widget.state.settings.trafficChartMode;
    final data = _computeBreakdown();

    final segments = switch (mode) {
      KansoTrafficChartMode.upDown => <_DonutSegment>[
          _DonutSegment(
            label: '下载流量',
            bytes: data.downBytes,
            color: t.chartDownload,
          ),
          _DonutSegment(
            label: '上传流量',
            bytes: data.upBytes,
            color: t.chartUpload,
          ),
        ],
      KansoTrafficChartMode.proxyDirect => <_DonutSegment>[
          _DonutSegment(
            label: '代理流量',
            bytes: data.proxyBytes,
            color: t.chartUpload,
          ),
          _DonutSegment(
            label: '直连流量',
            bytes: data.directBytes,
            color: t.statusGood,
          ),
        ],
      KansoTrafficChartMode.fourWay => <_DonutSegment>[
          _DonutSegment(
            label: '代理下载',
            bytes: data.proxyDown,
            color: t.chartDownload,
          ),
          _DonutSegment(
            label: '代理上传',
            bytes: data.proxyUp,
            color: t.chartUpload,
          ),
          _DonutSegment(
            label: '直连下载',
            bytes: data.directDown,
            color: t.statusGood,
          ),
          _DonutSegment(
            label: '直连上传',
            bytes: data.directUp,
            color: t.accent,
          ),
        ],
    };

    final totalFormatted =
        data.totalBytes > 0 ? formatKansoBytes(data.totalBytes) : '0 B';
    final splitParts = totalFormatted.split(' ');
    final centerVal = splitParts.isNotEmpty ? splitParts.first : '0';
    final centerUnit = splitParts.length > 1 ? splitParts[1] : 'B';

    return KansoSolidCard(
      onTap: widget.onOpenRanking,
      glowColor: t.accent,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            children: <Widget>[
              Icon(Icons.donut_large_rounded, size: 15, color: t.accent),
              const SizedBox(width: 6),
              Text(
                '流量分布',
                style: KansoTypography.bodySecondary(t.textPrimary).copyWith(
                  fontSize: 13,
                  fontWeight: FontWeight.w600,
                ),
              ),
              const Spacer(),
              _RangePill(
                label: '今日',
                selected: _range == _TrafficRingRange.today,
                onTap: () => setState(() => _range = _TrafficRingRange.today),
              ),
              const SizedBox(width: 4),
              _RangePill(
                label: '本周',
                selected: _range == _TrafficRingRange.week,
                onTap: () => setState(() => _range = _TrafficRingRange.week),
              ),
              const SizedBox(width: 4),
              _RangePill(
                label: '全部',
                selected: _range == _TrafficRingRange.all,
                onTap: () => setState(() => _range = _TrafficRingRange.all),
              ),
            ],
          ),
          const SizedBox(height: KansoSpacing.s16),
          Row(
            crossAxisAlignment: CrossAxisAlignment.center,
            children: <Widget>[
              TweenAnimationBuilder<double>(
                key: ValueKey<String>('${_range.name}_${mode.name}'),
                tween: Tween<double>(begin: disableAnim ? 1.0 : 0.0, end: 1.0),
                duration: disableAnim
                    ? Duration.zero
                    : const Duration(milliseconds: 580),
                curve: const Cubic(0.16, 1.0, 0.3, 1.0),
                builder: (context, progress, _) {
                  return SizedBox(
                    width: 108,
                    height: 108,
                    child: Stack(
                      alignment: Alignment.center,
                      children: <Widget>[
                        CustomPaint(
                          size: const Size.square(108),
                          painter: _EvilMixDonutPainter(
                            segments: segments,
                            totalBytes: data.totalBytes,
                            progress: progress,
                            hoveredIndex: _hoveredIndex,
                            trackColor: t.surfaceSubtle,
                            innerRimColor: t.borderHairline,
                          ),
                        ),
                        AnimatedSwitcher(
                          duration: disableAnim
                              ? Duration.zero
                              : const Duration(milliseconds: 220),
                          switchInCurve: KansoMotion.curveEaseOut,
                          child: Column(
                            key: ValueKey<String>('$centerVal$centerUnit'),
                            mainAxisSize: MainAxisSize.min,
                            children: <Widget>[
                              Text(
                                centerVal,
                                maxLines: 1,
                                style: KansoTypography.codeMono(t.textPrimary)
                                    .copyWith(
                                  fontSize: 16,
                                  fontWeight: FontWeight.w700,
                                  height: 1.05,
                                ),
                              ),
                              const SizedBox(height: 2),
                              Text(
                                '$centerUnit · 总流量',
                                style:
                                    KansoTypography.badgeMicro(t.textTertiary)
                                        .copyWith(fontSize: 9.5),
                              ),
                            ],
                          ),
                        ),
                      ],
                    ),
                  );
                },
              ),
              const SizedBox(width: KansoSpacing.s16),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  mainAxisSize: MainAxisSize.min,
                  children: <Widget>[
                    for (var i = 0; i < segments.length; i++) ...<Widget>[
                      _EvilLegendRow(
                        color: segments[i].color,
                        label: segments[i].label,
                        value: formatKansoBytes(segments[i].bytes),
                        highlighted: _hoveredIndex == i,
                        dimmed: _hoveredIndex != null && _hoveredIndex != i,
                        onHoverChanged: (hovering) {
                          setState(() => _hoveredIndex = hovering ? i : null);
                        },
                      ),
                      if (i < segments.length - 1) const SizedBox(height: 8),
                    ],
                  ],
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }
}

class _RangePill extends StatelessWidget {
  const _RangePill({
    required this.label,
    required this.selected,
    required this.onTap,
  });

  final String label;
  final bool selected;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    return GestureDetector(
      behavior: HitTestBehavior.opaque,
      onTap: () {
        KansoHaptics.selection();
        onTap();
      },
      child: AnimatedContainer(
        duration: KansoMotion.durationFast,
        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
        decoration: BoxDecoration(
          color: selected ? t.accent : t.surfaceSubtle,
          borderRadius: BorderRadius.circular(KansoRadii.pill),
        ),
        child: Text(
          label,
          style: KansoTypography.bodySecondary(
            selected ? t.onAccent : t.textTertiary,
          ).copyWith(
            fontSize: 11,
            fontWeight: selected ? FontWeight.w600 : FontWeight.w500,
          ),
        ),
      ),
    );
  }
}

class _EvilLegendRow extends StatelessWidget {
  const _EvilLegendRow({
    required this.color,
    required this.label,
    required this.value,
    required this.highlighted,
    required this.dimmed,
    required this.onHoverChanged,
  });

  final Color color;
  final String label;
  final String value;
  final bool highlighted;
  final bool dimmed;
  final ValueChanged<bool> onHoverChanged;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    return MouseRegion(
      onEnter: (_) => onHoverChanged(true),
      onExit: (_) => onHoverChanged(false),
      child: AnimatedOpacity(
        duration: KansoMotion.durationFast,
        opacity: dimmed ? 0.42 : 1.0,
        child: Row(
          children: <Widget>[
            // EvilCharts 10x10 rounded square swatch
            Container(
              width: 10,
              height: 10,
              decoration: BoxDecoration(
                color: color,
                borderRadius: BorderRadius.circular(3),
                boxShadow: highlighted
                    ? <BoxShadow>[
                        BoxShadow(
                          color: color.withValues(alpha: 0.55),
                          blurRadius: 6,
                        ),
                      ]
                    : null,
              ),
            ),
            const SizedBox(width: 8),
            Expanded(
              child: Text(
                label,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: KansoTypography.bodySecondary(
                  highlighted ? t.textPrimary : t.textSecondary,
                ).copyWith(
                  fontSize: 12,
                  fontWeight: highlighted ? FontWeight.w600 : FontWeight.w500,
                ),
              ),
            ),
            const SizedBox(width: 6),
            Text(
              value,
              style: KansoTypography.codeMono(t.textPrimary).copyWith(
                fontSize: 12,
                fontWeight: FontWeight.w700,
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _EvilMixDonutPainter extends CustomPainter {
  const _EvilMixDonutPainter({
    required this.segments,
    required this.totalBytes,
    required this.progress,
    required this.hoveredIndex,
    required this.trackColor,
    required this.innerRimColor,
  });

  final List<_DonutSegment> segments;
  final int totalBytes;
  final double progress;
  final int? hoveredIndex;
  final Color trackColor;
  final Color innerRimColor;

  @override
  void paint(Canvas canvas, Size size) {
    const stroke = 12.0;
    final center = Offset(size.width / 2, size.height / 2);
    final outerRadius = (math.min(size.width, size.height) - stroke) / 2;
    final rect = Rect.fromCircle(center: center, radius: outerRadius);

    // Subtle background track
    canvas.drawCircle(
      center,
      outerRadius,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = stroke
        ..color = trackColor,
    );

    // EvilCharts signature concentric inner hairline circle framing the center total
    canvas.drawCircle(
      center,
      outerRadius - stroke / 2 - 5.5,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 0.85
        ..color = innerRimColor.withValues(alpha: 0.65),
    );

    if (totalBytes <= 0) return;

    final activeIndices = <int>[
      for (var i = 0; i < segments.length; i++)
        if (segments[i].bytes > 0) i,
    ];
    if (activeIndices.isEmpty) return;

    const full = math.pi * 2;
    final nonZeroCount = activeIndices.length;

    // Exact cap-aware gap math: each StrokeCap.round protrudes by (stroke / 2) / outerRadius
    // past the arc endpoint. Reserving `2 * capAngle + visualGap` guarantees crisp empty
    // separation between every pair of segments (even 1% vs 99%) with zero overlap.
    final capAngle = (stroke / 2) / math.max(1.0, outerRadius);
    final gap = nonZeroCount > 1 ? (capAngle * 2.0 + 0.06) : 0.0;
    final totalGap = gap * nonZeroCount;
    final usableArc = (full - totalGap).clamp(0.1, full);

    // Ensure every non-zero segment gets at least a clean minimum visible arc,
    // distributing the remaining usable arc strictly proportionally by bytes.
    final minArc = nonZeroCount > 1 ? math.min(0.05, usableArc / (nonZeroCount * 2)) : 0.0;
    final extraArc = (usableArc - minArc * nonZeroCount).clamp(0.0, usableArc);

    var cursor = -math.pi / 2 + gap / 2;

    for (final i in activeIndices) {
      final seg = segments[i];
      final frac = (seg.bytes / totalBytes).clamp(0.0, 1.0);
      final targetSweep = minArc + extraArc * frac;
      final sweep = (targetSweep * progress).clamp(0.008, full);
      final isHovered = hoveredIndex == i;
      final dimmed = hoveredIndex != null && !isHovered;
      final alpha = dimmed ? 0.34 : 1.0;

      // Subtle glow behind arc
      if (isHovered || !dimmed) {
        canvas.drawArc(
          rect,
          cursor,
          sweep,
          false,
          Paint()
            ..style = PaintingStyle.stroke
            ..strokeWidth = isHovered ? stroke + 2.5 : stroke + 1.0
            ..strokeCap = StrokeCap.round
            ..color = seg.color.withValues(alpha: isHovered ? 0.48 : 0.22)
            ..maskFilter = MaskFilter.blur(
              BlurStyle.normal,
              isHovered ? 6.0 : 3.5,
            ),
        );
      }

      // Main thick rounded-cap segment arc
      canvas.drawArc(
        rect,
        cursor,
        sweep,
        false,
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = isHovered ? stroke + 1.5 : stroke
          ..strokeCap = StrokeCap.round
          ..color = seg.color.withValues(alpha: alpha),
      );

      cursor += targetSweep + gap;
    }
  }

  @override
  bool shouldRepaint(covariant _EvilMixDonutPainter oldDelegate) =>
      oldDelegate.segments != segments ||
      oldDelegate.totalBytes != totalBytes ||
      oldDelegate.progress != progress ||
      oldDelegate.hoveredIndex != hoveredIndex;
}
