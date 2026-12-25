import 'dart:math' as math;

import 'package:material_ui/material_ui.dart';

import '../../../design/kanso_design.dart';
import '../../../state/kanso_models.dart';

enum _TrafficRingRange { today, week, all }

/// Modular animated Traffic Usage & Proxy/Direct Share Ring card
/// (`Kanso · Velvet Carbon + Signature Indigo + Mint Emerald`).
///
/// Zero mock values: computes strictly from real [KansoAppState.timelineEvents],
/// [KansoAppState.hourlyBuckets], and cumulative up/down byte counters.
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

  ({int proxyBytes, int directBytes, int totalBytes}) _computeShare() {
    final s = widget.state;
    final now = DateTime.now();
    final cutoff = switch (_range) {
      _TrafficRingRange.today => DateTime(now.year, now.month, now.day),
      _TrafficRingRange.week => now.subtract(const Duration(days: 7)),
      _TrafficRingRange.all => DateTime.fromMillisecondsSinceEpoch(0),
    };

    final cutoffMs = cutoff.millisecondsSinceEpoch;
    final cutoffHour = cutoffMs ~/ 3600000;

    // 1. Sample proxy vs direct ratio from recent timeline + live connections.
    var sampleProxy = 0;
    var sampleDirect = 0;
    for (final ev in s.timelineEvents) {
      if (ev.tsUnixMs > 0 && ev.tsUnixMs < cutoffMs) continue;
      final bytes = ev.bytesUp + ev.bytesDown;
      final outUpper = ev.outboundLabel.toUpperCase();
      final actUpper = ev.action.toUpperCase();
      if (outUpper == 'DIRECT' ||
          outUpper == 'REJECT' ||
          actUpper == 'DIRECT' ||
          actUpper == 'REJECT') {
        sampleDirect += bytes;
      } else {
        sampleProxy += bytes;
      }
    }
    for (final c in s.activeConnList) {
      final bytes = c.bytesUp + c.bytesDown;
      final outUpper = c.outboundLabel.toUpperCase();
      final actUpper = c.action.toUpperCase();
      if (outUpper == 'DIRECT' ||
          outUpper == 'REJECT' ||
          actUpper == 'DIRECT' ||
          actUpper == 'REJECT') {
        sampleDirect += bytes;
      } else {
        sampleProxy += bytes;
      }
    }
    final sampleTotal = sampleProxy + sampleDirect;

    // 2. Compute true total volume from hourlyBuckets & cumulative counters
    //    so totals never get artificially capped by the 1,000-event ring.
    var bucketTotal = 0;
    for (final h in s.hourlyBuckets) {
      if (_range != _TrafficRingRange.all && h.hourBucket < cutoffHour) {
        continue;
      }
      bucketTotal += h.bytesUp + h.bytesDown;
    }

    final cumulativeTotal = s.totalUpBytes + s.totalDownBytes;
    var trueTotal = bucketTotal > sampleTotal ? bucketTotal : sampleTotal;
    if (_range == _TrafficRingRange.all) {
      if (cumulativeTotal > trueTotal) trueTotal = cumulativeTotal;
    } else if (_range == _TrafficRingRange.today) {
      final todayReported = s.todayTotalBytes ?? cumulativeTotal;
      if (todayReported > trueTotal) trueTotal = todayReported;
    } else if (cumulativeTotal > trueTotal) {
      trueTotal = cumulativeTotal;
    }

    if (trueTotal <= 0) {
      return (proxyBytes: 0, directBytes: 0, totalBytes: 0);
    }
    if (sampleTotal <= 0) {
      return (proxyBytes: trueTotal, directBytes: 0, totalBytes: trueTotal);
    }
    final proxyRatio = (sampleProxy / sampleTotal).clamp(0.0, 1.0);
    final proxy = (trueTotal * proxyRatio).round();
    final direct = (trueTotal - proxy).clamp(0, trueTotal);
    return (proxyBytes: proxy, directBytes: direct, totalBytes: trueTotal);
  }

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final disableAnim = MediaQuery.disableAnimationsOf(context);
    final share = _computeShare();
    final proxyRatio =
        share.totalBytes > 0 ? (share.proxyBytes / share.totalBytes).clamp(0.0, 1.0) : 0.0;
    final directRatio =
        share.totalBytes > 0 ? (share.directBytes / share.totalBytes).clamp(0.0, 1.0) : 0.0;

    return KansoSolidCard(
      onTap: widget.onOpenRanking,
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
            children: <Widget>[
              TweenAnimationBuilder<double>(
                tween: Tween<double>(end: proxyRatio),
                duration: disableAnim
                    ? Duration.zero
                    : const Duration(milliseconds: 480),
                curve: const Cubic(0.16, 1.0, 0.3, 1.0),
                builder: (context, animProxy, _) {
                  return TweenAnimationBuilder<double>(
                    tween: Tween<double>(end: directRatio),
                    duration: disableAnim
                        ? Duration.zero
                        : const Duration(milliseconds: 480),
                    curve: const Cubic(0.16, 1.0, 0.3, 1.0),
                    builder: (context, animDirect, _) {
                      final pct = (animProxy * 100).round();
                      return SizedBox(
                        width: 88,
                        height: 88,
                        child: Stack(
                          alignment: Alignment.center,
                          children: <Widget>[
                            CustomPaint(
                              size: const Size.square(88),
                              painter: _DualArcRingPainter(
                                proxyRatio: animProxy,
                                directRatio: animDirect,
                                proxyColor: t.accent,
                                directColor: t.statusGood,
                                trackColor: t.surfaceSubtle,
                              ),
                            ),
                            Column(
                              mainAxisSize: MainAxisSize.min,
                              children: <Widget>[
                                Text(
                                  share.totalBytes > 0 ? '$pct%' : '—',
                                  style: KansoTypography.codeMono(t.textPrimary)
                                      .copyWith(
                                    fontSize: 16,
                                    fontWeight: FontWeight.w700,
                                  ),
                                ),
                                Text(
                                  '代理占比',
                                  style: KansoTypography.bodySecondary(
                                    t.textTertiary,
                                  ).copyWith(fontSize: 10),
                                ),
                              ],
                            ),
                          ],
                        ),
                      );
                    },
                  );
                },
              ),
              const SizedBox(width: KansoSpacing.s16),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      '总流量',
                      style: KansoTypography.bodySecondary(t.textTertiary)
                          .copyWith(fontSize: 11),
                    ),
                    const SizedBox(height: 2),
                    KansoSplitMetric(
                      formatted: share.totalBytes > 0
                          ? formatKansoBytes(share.totalBytes)
                          : '0 B',
                      valueSize: 20,
                      unitSize: 11,
                    ),
                    const SizedBox(height: 10),
                    _LegendRow(
                      color: t.accent,
                      label: '代理流量',
                      value: formatKansoBytes(share.proxyBytes),
                    ),
                    const SizedBox(height: 5),
                    _LegendRow(
                      color: t.statusGood,
                      label: '直连流量',
                      value: formatKansoBytes(share.directBytes),
                    ),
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

class _LegendRow extends StatelessWidget {
  const _LegendRow({
    required this.color,
    required this.label,
    required this.value,
  });

  final Color color;
  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    return Row(
      children: <Widget>[
        Container(
          width: 7,
          height: 7,
          decoration: BoxDecoration(color: color, shape: BoxShape.circle),
        ),
        const SizedBox(width: 6),
        Text(
          label,
          style: KansoTypography.bodySecondary(t.textSecondary)
              .copyWith(fontSize: 11.5),
        ),
        const Spacer(),
        Text(
          value,
          style: KansoTypography.codeMono(t.textPrimary)
              .copyWith(fontSize: 11.5, fontWeight: FontWeight.w600),
        ),
      ],
    );
  }
}

class _DualArcRingPainter extends CustomPainter {
  const _DualArcRingPainter({
    required this.proxyRatio,
    required this.directRatio,
    required this.proxyColor,
    required this.directColor,
    required this.trackColor,
  });

  final double proxyRatio;
  final double directRatio;
  final Color proxyColor;
  final Color directColor;
  final Color trackColor;

  @override
  void paint(Canvas canvas, Size size) {
    const stroke = 8.0;
    final rect = const Offset(stroke / 2, stroke / 2) &
        Size(size.width - stroke, size.height - stroke);
    final trackPaint = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = stroke
      ..color = trackColor;
    canvas.drawOval(rect, trackPaint);

    const start = -math.pi / 2;
    const full = math.pi * 2;
    final gap = (proxyRatio > 0.01 && directRatio > 0.01) ? 0.10 : 0.0;

    if (proxyRatio > 0.005) {
      final sweep = (full * proxyRatio - gap).clamp(0.04, full);
      final p = Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = stroke
        ..strokeCap = StrokeCap.round
        ..color = proxyColor;
      canvas.drawArc(rect, start, sweep, false, p);
    }
    if (directRatio > 0.005) {
      final dStart = start + full * proxyRatio + gap / 2;
      final sweep = (full * directRatio - gap).clamp(0.04, full);
      final p = Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = stroke
        ..strokeCap = StrokeCap.round
        ..color = directColor;
      canvas.drawArc(rect, dStart, sweep, false, p);
    }
  }

  @override
  bool shouldRepaint(covariant _DualArcRingPainter oldDelegate) =>
      oldDelegate.proxyRatio != proxyRatio ||
      oldDelegate.directRatio != directRatio ||
      oldDelegate.proxyColor != proxyColor ||
      oldDelegate.directColor != directColor ||
      oldDelegate.trackColor != trackColor;
}
