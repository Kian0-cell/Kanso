import 'package:material_ui/material_ui.dart';

import '../../../design/kanso_design.dart';
import '../../../state/kanso_models.dart';

enum _WorkbenchChartKind { bar, area }

enum _WorkbenchWindow { day24h, week7d, month30d }

/// EvilCharts + BoardUI Telemetry Trend Card mirroring the website's
/// `Xo 内核遥测工作台` panel:
/// - Switch smoothly between 45° Diagonal Hatched Neon Bar Chart (`24H`/`7D`/`30D`)
///   and Dual-Channel Live Glow Spline Area Chart (`↑`/`↓`).
/// - Strictly backed by real `state.hourlyBuckets` & `state.speedHistory*` (zero fake data).
class KansoWorkbenchTrendCard extends StatefulWidget {
  const KansoWorkbenchTrendCard({
    super.key,
    required this.state,
    required this.onOpenInsights,
  });

  final KansoAppState state;
  final VoidCallback onOpenInsights;

  @override
  State<KansoWorkbenchTrendCard> createState() =>
      _KansoWorkbenchTrendCardState();
}

class _KansoWorkbenchTrendCardState extends State<KansoWorkbenchTrendCard> {
  _WorkbenchChartKind _kind = _WorkbenchChartKind.bar;
  int _prevKindIdx = 0;
  _WorkbenchWindow _window = _WorkbenchWindow.day24h;

  List<KansoEvilBarPoint> _buildBarPoints() {
    final buckets = widget.state.hourlyBuckets;
    final now = DateTime.now();

    if (_window == _WorkbenchWindow.day24h) {
      // Full 24 hourly buckets (00:00..23:00) for dense, tight EvilCharts bars
      // without wide empty gaps across desktop widths.
      final startOfDay = DateTime(now.year, now.month, now.day);
      final dayStartHour = startOfDay.millisecondsSinceEpoch ~/ 3600000;
      final slots = List<({double dl, double ul})>.generate(
        24,
        (_) => (dl: 0.0, ul: 0.0),
      );
      for (final b in buckets) {
        final offset = b.hourBucket - dayStartHour;
        if (offset >= 0 && offset < 24) {
          final cur = slots[offset];
          slots[offset] = (
            dl: cur.dl + b.bytesDown.toDouble(),
            ul: cur.ul + b.bytesUp.toDouble(),
          );
        }
      }
      return List<KansoEvilBarPoint>.generate(24, (i) {
        final hh = i.toString().padLeft(2, '0');
        return KansoEvilBarPoint(
          label: '$hh:00',
          download: slots[i].dl,
          upload: slots[i].ul,
        );
      });
    }

    if (_window == _WorkbenchWindow.week7d) {
      // Last 7 days ending today.
      final today = DateTime(now.year, now.month, now.day);
      final days = List<({DateTime date, double dl, double ul})>.generate(7, (i) {
        final d = today.subtract(Duration(days: 6 - i));
        return (date: d, dl: 0.0, ul: 0.0);
      });
      final startHour = days.first.date.millisecondsSinceEpoch ~/ 3600000;
      for (final b in buckets) {
        final diffH = b.hourBucket - startHour;
        if (diffH >= 0 && diffH < 7 * 24) {
          final dayIdx = (diffH ~/ 24).clamp(0, 6);
          final cur = days[dayIdx];
          days[dayIdx] = (
            date: cur.date,
            dl: cur.dl + b.bytesDown.toDouble(),
            ul: cur.ul + b.bytesUp.toDouble(),
          );
        }
      }
      return days.map((d) {
        final m = d.date.month.toString().padLeft(2, '0');
        final day = d.date.day.toString().padLeft(2, '0');
        return KansoEvilBarPoint(
          label: '$m-$day',
          download: d.dl,
          upload: d.ul,
        );
      }).toList(growable: false);
    }

    // Full 30 daily bars for 30D view.
    final today = DateTime(now.year, now.month, now.day);
    final startDate = today.subtract(const Duration(days: 29));
    final startHour = startDate.millisecondsSinceEpoch ~/ 3600000;
    final bins = List<({double dl, double ul})>.generate(
      30,
      (_) => (dl: 0.0, ul: 0.0),
    );
    for (final b in buckets) {
      final diffH = b.hourBucket - startHour;
      if (diffH >= 0 && diffH < 30 * 24) {
        final dayIdx = (diffH ~/ 24).clamp(0, 29);
        final cur = bins[dayIdx];
        bins[dayIdx] = (
          dl: cur.dl + b.bytesDown.toDouble(),
          ul: cur.ul + b.bytesUp.toDouble(),
        );
      }
    }
    return List<KansoEvilBarPoint>.generate(30, (i) {
      final d = startDate.add(Duration(days: i));
      final label =
          '${d.month.toString().padLeft(2, '0')}-${d.day.toString().padLeft(2, '0')}';
      return KansoEvilBarPoint(
        label: label,
        download: bins[i].dl,
        upload: bins[i].ul,
      );
    });
  }

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final state = widget.state;
    final isConnected =
        state.connectionState == KansoConnectionVisualState.connected;
    final points = _buildBarPoints();

    return KansoSolidCard(
      padding: EdgeInsets.zero,
      glowColor: t.accent,
      enableBorderBeam: isConnected,
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          // BoardUI luminous top hairline
          Container(
            height: 2,
            decoration: BoxDecoration(
              gradient: LinearGradient(
                colors: <Color>[
                  t.accent.withValues(alpha: 0.0),
                  t.accent.withValues(alpha: 0.85),
                  t.statusGood.withValues(alpha: 0.72),
                  t.accent.withValues(alpha: 0.0),
                ],
              ),
            ),
          ),
          Padding(
            padding: const EdgeInsets.all(KansoSpacing.s16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                Wrap(
                  spacing: 10,
                  runSpacing: 8,
                  alignment: WrapAlignment.spaceBetween,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: <Widget>[
                    Row(
                      mainAxisSize: MainAxisSize.min,
                      children: <Widget>[
                        Container(
                          width: 28,
                          height: 28,
                          decoration: BoxDecoration(
                            color: t.accent.withValues(alpha: 0.14),
                            borderRadius: BorderRadius.circular(8),
                          ),
                          child: Icon(
                            _kind == _WorkbenchChartKind.bar
                                ? Icons.bar_chart_rounded
                                : Icons.show_chart_rounded,
                            size: 16,
                            color: t.accent,
                          ),
                        ),
                        const SizedBox(width: 10),
                        Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: <Widget>[
                            Text(
                              _kind == _WorkbenchChartKind.bar
                                  ? '流量趋势 · 斜纹霓虹柱图'
                                  : '实时速率 · 双通道辉光曲线',
                              style: KansoTypography.bodyPrimary(t.textPrimary)
                                  .copyWith(
                                fontSize: 13.5,
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                            Text(
                              _kind == _WorkbenchChartKind.bar
                                  ? '实时分桶统计（十进制 GB / MB） · 悬停查看精准读写详情'
                                  : '双向吞吐波形（Mbps / Kbps） · 悬停十字准星采样',
                              style: KansoTypography.bodySecondary(
                                t.textTertiary,
                              ).copyWith(fontSize: 11),
                            ),
                          ],
                        ),
                      ],
                    ),
                    Wrap(
                      spacing: 8,
                      runSpacing: 6,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      children: <Widget>[
                        SizedBox(
                          width: 122,
                          child: KansoSegmentedPill<_WorkbenchChartKind>(
                            height: 28,
                            motionTier: state.settings.motionTier,
                            items: const <KansoSegmentItem<_WorkbenchChartKind>>[
                              KansoSegmentItem(
                                value: _WorkbenchChartKind.bar,
                                label: '柱图',
                              ),
                              KansoSegmentItem(
                                value: _WorkbenchChartKind.area,
                                label: '曲线',
                              ),
                            ],
                            selected: _kind,
                            onChanged: (v) => setState(() {
                              _prevKindIdx = _kind.index;
                              _kind = v;
                            }),
                          ),
                        ),
                        if (_kind == _WorkbenchChartKind.bar)
                          SizedBox(
                            width: 156,
                            child: KansoSegmentedPill<_WorkbenchWindow>(
                              height: 28,
                              motionTier: state.settings.motionTier,
                              items: const <KansoSegmentItem<_WorkbenchWindow>>[
                                KansoSegmentItem(
                                  value: _WorkbenchWindow.day24h,
                                  label: '24H',
                                ),
                                KansoSegmentItem(
                                  value: _WorkbenchWindow.week7d,
                                  label: '7D',
                                ),
                                KansoSegmentItem(
                                  value: _WorkbenchWindow.month30d,
                                  label: '30D',
                                ),
                              ],
                              selected: _window,
                              onChanged: (v) => setState(() => _window = v),
                            ),
                          ),
                        KansoActionButton(
                          label: '排行',
                          icon: Icons.north_east_rounded,
                          height: 28,
                          onPressed: widget.onOpenInsights,
                        ),
                      ],
                    ),
                  ],
                ),
                const SizedBox(height: KansoSpacing.s12),
                KansoTabTransition(
                  childKey: ValueKey<String>('$_kind-$_window'),
                  direction: _kind.index >= _prevKindIdx ? 1 : -1,
                  motionTier: state.settings.motionTier,
                  child: _kind == _WorkbenchChartKind.bar
                      ? KansoEvilBarChart(
                          points: points,
                          height: 176,
                          formatValue: (v) => formatKansoBytes(v.round()),
                        )
                      : Padding(
                          padding: const EdgeInsets.only(top: 10),
                          child: KansoLiveSpeedChart(
                            uploadSamples: state.speedHistoryUp,
                            downloadSamples: state.speedHistoryDown,
                            height: 166,
                          ),
                        ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
