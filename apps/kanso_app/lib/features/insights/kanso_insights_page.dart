import 'dart:io' show Platform;

import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../design/kanso_design.dart';
import '../../state/kanso_models.dart';
import '../../state/kanso_providers.dart';

enum _InsightsTab { timeline, ranking, simulator }

enum _StreamKind { connections, dns }

enum _ActionFilter { all, proxy, direct, reject }

/// Upgraded Insights suite (`洞察`):
/// - `时间线`: Split Master-Detail live monitor (`连接 | DNS`, 4-KPI strip,
///   throughput summary, routing mix bar, top hosts table, waterfall detail)
/// - `流量排行`: Hero analytics card with radial tick ring gauge & hourly bar
///   chart + 3-column breakdown (`应用` / `域名` / `节点`, hides `应用` on iOS)
/// - `规则模拟`: Direct `xo-router::evaluate()` + What-If comparison
///
/// Zero mock values; strictly uses Kanso Cobalt/Obsidian tokens.
class KansoInsightsPage extends ConsumerStatefulWidget {
  const KansoInsightsPage({super.key, this.initialTab = 0});

  final int initialTab;

  @override
  ConsumerState<KansoInsightsPage> createState() => _KansoInsightsPageState();
}

class _KansoInsightsPageState extends ConsumerState<KansoInsightsPage> {
  late _InsightsTab _tab;
  int _prevTabIdx = 0;
  _StreamKind _streamKind = _StreamKind.connections;
  _ActionFilter _actionFilter = _ActionFilter.all;
  bool _sortHostsByBytes = false;
  KansoTimelineRow? _selectedEvent;
  final _hostCtrl = TextEditingController();
  final _portCtrl = TextEditingController(text: '443');
  final _overlayCtrl = TextEditingController();

  @override
  void initState() {
    super.initState();
    _tab = _InsightsTab.values[widget.initialTab.clamp(0, 2)];
  }

  @override
  void dispose() {
    _hostCtrl.dispose();
    _portCtrl.dispose();
    _overlayCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final state = ref.watch(kansoAppProvider);

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Padding(
          padding: const EdgeInsets.fromLTRB(
            KansoSpacing.s24,
            KansoSpacing.s20,
            KansoSpacing.s24,
            KansoSpacing.s16,
          ),
          child: Wrap(
            spacing: 16,
            runSpacing: 12,
            alignment: WrapAlignment.spaceBetween,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: <Widget>[
              Text('洞察', style: KansoTypography.titlePage(t.textPrimary)),
              Wrap(
                spacing: 10,
                runSpacing: 8,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: <Widget>[
                  SizedBox(
                    width: 300,
                    child: KansoSegmentedPill<_InsightsTab>(
                      items: const <KansoSegmentItem<_InsightsTab>>[
                        KansoSegmentItem(
                            value: _InsightsTab.timeline, label: '时间线'),
                        KansoSegmentItem(
                            value: _InsightsTab.ranking, label: '流量排行'),
                        KansoSegmentItem(
                            value: _InsightsTab.simulator, label: '规则模拟'),
                      ],
                      selected: _tab,
                      onChanged: (v) => setState(() {
                        _prevTabIdx = _tab.index;
                        _tab = v;
                      }),
                      motionTier: state.settings.motionTier,
                      height: 34,
                    ),
                  ),
                  if (state.timelineEvents.isNotEmpty)
                    KansoActionButton(
                      label: '仅清请求',
                      icon: Icons.playlist_remove_rounded,
                      onPressed: () async {
                        final ok = await KansoConfirmDialog.show(
                          context,
                          title: '仅清空最近请求记录？',
                          message:
                              '仅删除 ${state.timelineEvents.length} 条最近请求，累计流量、峰值速率和分时段柱图都会保留。',
                          confirmLabel: '确认清空',
                          cancelLabel: '取消',
                        );
                        if (!ok || !context.mounted) return;
                        ref
                            .read(kansoAppProvider.notifier)
                            .clearRecentRequestsOnly();
                        KansoToast.show(
                          context,
                          message: '已清空最近请求记录',
                          tone: KansoStatusKind.good,
                        );
                      },
                    ),
                  if (state.timelineEvents.isNotEmpty ||
                      state.dnsQueries.isNotEmpty ||
                      state.totalUpBytes > 0 ||
                      state.totalDownBytes > 0)
                    KansoAnimatedPress(
                      onTap: () async {
                        final ok = await KansoConfirmDialog.show(
                          context,
                          title: '清空历史流量与请求记录？',
                          message: '将清空累计流量、峰值速率、最近请求、DNS 查询记录和分时段柱图，不会影响已保存的节点与设置。',
                          confirmLabel: '确认清空',
                          cancelLabel: '取消',
                        );
                        if (!ok || !context.mounted) return;
                        ref.read(kansoAppProvider.notifier).clearHistory();
                        setState(() => _selectedEvent = null);
                        KansoToast.show(
                          context,
                          message: '已清空历史统计与记录',
                          tone: KansoStatusKind.good,
                        );
                      },
                      child: Container(
                        height: 34,
                        padding: const EdgeInsets.symmetric(horizontal: 12),
                        decoration: BoxDecoration(
                          color: t.surface,
                          borderRadius: BorderRadius.circular(KansoRadii.pill),
                          border: Border.all(
                            color: t.borderHairline,
                            width: KansoRadii.hairlineWidth(context),
                          ),
                        ),
                        child: Row(
                          mainAxisSize: MainAxisSize.min,
                          children: <Widget>[
                            Icon(
                              Icons.delete_outline_rounded,
                              size: 14,
                              color: t.textSecondary,
                            ),
                            const SizedBox(width: 5),
                            Text(
                              '清空历史',
                              style: KansoTypography.bodySecondary(
                                t.textSecondary,
                              ).copyWith(fontSize: 12),
                            ),
                          ],
                        ),
                      ),
                    ),
                ],
              ),
            ],
          ),
        ),
        Expanded(
          child: KansoTabTransition(
            childKey: ValueKey<_InsightsTab>(_tab),
            direction: _tab.index >= _prevTabIdx ? 1 : -1,
            motionTier: state.settings.motionTier,
            child: switch (_tab) {
              _InsightsTab.timeline => _buildTimeline(context, state),
              _InsightsTab.ranking => _buildRanking(context, state),
              _InsightsTab.simulator => _buildSimulator(context, state),
            },
          ),
        ),
      ],
    );
  }

  Widget _buildTimeline(BuildContext context, KansoAppState state) {
    final t = context.kanso;
    final isWide = MediaQuery.sizeOf(context).width >= 1020;

    final isDnsStream = _streamKind == _StreamKind.dns;
    final filteredConns = state.timelineEvents.where((e) {
      final act = e.action.toUpperCase();
      return switch (_actionFilter) {
        _ActionFilter.all => true,
        _ActionFilter.proxy => act == 'PROXY',
        _ActionFilter.direct => act == 'DIRECT',
        _ActionFilter.reject => act == 'REJECT',
      };
    }).toList(growable: false);
    final filteredDns = state.dnsQueries;
    final dnsCacheRate = state.dnsTotalQueries > 0
        ? '${((state.dnsCacheHits / state.dnsTotalQueries) * 100).toStringAsFixed(0)}%'
        : '—';

    final proxyCount = state.timelineEvents
        .where((e) => e.action.toUpperCase() == 'PROXY')
        .length;
    final directCount = state.timelineEvents
        .where((e) => e.action.toUpperCase() == 'DIRECT')
        .length;
    final rejectCount = state.timelineEvents
        .where((e) => e.action.toUpperCase() == 'REJECT')
        .length;

    // Aggregate top hosts from real events only.
    final hostMap = <String, ({String outbound, int count, int bytes})>{};
    for (final e in state.timelineEvents) {
      final cur = hostMap[e.targetDisplay];
      final b = e.bytesUp + e.bytesDown;
      if (cur == null) {
        hostMap[e.targetDisplay] =
            (outbound: e.outboundLabel, count: 1, bytes: b);
      } else {
        hostMap[e.targetDisplay] = (
          outbound: cur.outbound,
          count: cur.count + 1,
          bytes: cur.bytes + b,
        );
      }
    }
    final topHosts = hostMap.entries.toList()
      ..sort((a, b) => _sortHostsByBytes
          ? b.value.bytes.compareTo(a.value.bytes)
          : b.value.count.compareTo(a.value.count));

    final leftPane = Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        KansoSegmentedPill<_StreamKind>(
          items: const <KansoSegmentItem<_StreamKind>>[
            KansoSegmentItem(value: _StreamKind.connections, label: '连接'),
            KansoSegmentItem(value: _StreamKind.dns, label: 'DNS'),
          ],
          selected: _streamKind,
          onChanged: (v) => setState(() => _streamKind = v),
          motionTier: state.settings.motionTier,
          height: 34,
        ),
        const SizedBox(height: KansoSpacing.s8),
        if (!isDnsStream)
          Wrap(
            spacing: 6,
            runSpacing: 6,
            children: <Widget>[
              KansoFilterPill(
                label: '全部',
                count: state.timelineEvents.length,
                selected: _actionFilter == _ActionFilter.all,
                onTap: () => setState(() => _actionFilter = _ActionFilter.all),
              ),
              KansoFilterPill(
                label: '代理',
                selected: _actionFilter == _ActionFilter.proxy,
                onTap: () => setState(() => _actionFilter = _ActionFilter.proxy),
              ),
              KansoFilterPill(
                label: '直连',
                selected: _actionFilter == _ActionFilter.direct,
                onTap: () => setState(() => _actionFilter = _ActionFilter.direct),
              ),
              KansoFilterPill(
                label: '拦截',
                selected: _actionFilter == _ActionFilter.reject,
                onTap: () => setState(() => _actionFilter = _ActionFilter.reject),
              ),
            ],
          )
        else
          Wrap(
            spacing: 6,
            runSpacing: 6,
            children: <Widget>[
              KansoRuleChip(label: '共 ${state.dnsTotalQueries} 次'),
              KansoRuleChip(
                label: '缓存命中 $dnsCacheRate',
                tone: KansoStatusKind.good,
              ),
            ],
          ),
        const SizedBox(height: KansoSpacing.s12),
        Expanded(
          child: isDnsStream
              ? (filteredDns.isEmpty
                  ? const KansoSolidCard(
                      padding: EdgeInsets.all(24),
                      child: Center(
                        child: KansoEmptyState(
                          icon: Icons.dns_outlined,
                          title: '暂无 DNS 查询记录',
                          description: '分流模式下触发规则 DNS 解析后将在此实时显示。',
                        ),
                      ),
                    )
                  : ListView.separated(
                      itemCount: filteredDns.length,
                      separatorBuilder: (_, _) =>
                          const SizedBox(height: KansoSpacing.s8),
                      itemBuilder: (ctx, i) {
                        final d = filteredDns[i];
                        return KansoSolidCard(
                          padding: const EdgeInsets.all(KansoSpacing.s12),
                          child: Row(
                            children: <Widget>[
                              KansoRuleChip(
                                label: d.cacheHit ? '缓存' : '上游',
                                tone: d.failed
                                    ? KansoStatusKind.error
                                    : (d.cacheHit
                                        ? KansoStatusKind.good
                                        : KansoStatusKind.neutral),
                              ),
                              const SizedBox(width: KansoSpacing.s8),
                              Expanded(
                                child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: <Widget>[
                                    Text(
                                      d.domain,
                                      maxLines: 1,
                                      overflow: TextOverflow.ellipsis,
                                      style: KansoTypography.codeMono(
                                        t.textPrimary,
                                      ).copyWith(fontSize: 12.5),
                                    ),
                                    Text(
                                      d.resultSummary,
                                      maxLines: 1,
                                      overflow: TextOverflow.ellipsis,
                                      style: KansoTypography.codeMono(
                                        d.failed
                                            ? t.statusError
                                            : t.textTertiary,
                                      ).copyWith(fontSize: 11),
                                    ),
                                  ],
                                ),
                              ),
                              Text(
                                d.latencyUs >= 1000
                                    ? '${(d.latencyUs / 1000).toStringAsFixed(1)} ms'
                                    : '${d.latencyUs} µs',
                                style: KansoTypography.codeMono(t.textSecondary)
                                    .copyWith(fontSize: 11.5),
                              ),
                            ],
                          ),
                        );
                      },
                    ))
              : (filteredConns.isEmpty
                  ? const KansoSolidCard(
                      padding: EdgeInsets.all(24),
                      child: Center(
                        child: KansoEmptyState(
                          icon: Icons.timeline_rounded,
                          title: '暂无记录',
                          description: '产生真实请求后，连接与规则命中会按时间实时呈现。',
                        ),
                      ),
                    )
                  : KansoSolidCard(
                      padding: const EdgeInsets.all(6),
                      child: ListView.separated(
                        itemCount: filteredConns.length,
                        separatorBuilder: (_, _) => Divider(
                          height: 1,
                          indent: 48,
                          color: t.borderHairline,
                        ),
                        itemBuilder: (ctx, i) {
                          final e = filteredConns[i];
                          final isSel = _selectedEvent?.eventId == e.eventId;
                          return KansoAnimatedPress(
                            onTap: () => setState(() => _selectedEvent = e),
                            child: AnimatedContainer(
                              duration: KansoMotion.durationFast,
                              padding: const EdgeInsets.symmetric(
                                horizontal: 10,
                                vertical: 9,
                              ),
                              decoration: ShapeDecoration(
                                color: isSel
                                    ? t.accentSoft
                                    : KansoColors.transparent,
                                shape: KansoShapes.squircle(12),
                              ),
                              child: Row(
                                children: <Widget>[
                                  Container(
                                    width: 30,
                                    height: 30,
                                    alignment: Alignment.center,
                                    decoration: ShapeDecoration(
                                      color: isSel
                                          ? t.accent.withValues(alpha: 0.22)
                                          : t.surfaceSubtle,
                                      shape: KansoShapes.squircle(9),
                                    ),
                                    child: Text(
                                      e.targetDisplay.isEmpty
                                          ? '•'
                                          : e.targetDisplay[0].toUpperCase(),
                                      style: KansoTypography.bodySecondary(
                                        isSel ? t.accent : t.textSecondary,
                                      ).copyWith(
                                        fontSize: 12,
                                        fontWeight: FontWeight.w700,
                                      ),
                                    ),
                                  ),
                                  const SizedBox(width: 10),
                                  Expanded(
                                    child: Column(
                                      crossAxisAlignment:
                                          CrossAxisAlignment.start,
                                      children: <Widget>[
                                        Text(
                                          e.targetDisplay,
                                          maxLines: 1,
                                          overflow: TextOverflow.ellipsis,
                                          style: KansoTypography.bodyPrimary(
                                            t.textPrimary,
                                          ).copyWith(
                                            fontSize: 12.5,
                                            fontWeight: isSel
                                                ? FontWeight.w600
                                                : FontWeight.w500,
                                          ),
                                        ),
                                        const SizedBox(height: 3),
                                        Row(
                                          children: <Widget>[
                                            KansoRuleChip(
                                              label: e.action,
                                              tone: e.action == 'REJECT'
                                                  ? KansoStatusKind.error
                                                  : (e.action == 'DIRECT'
                                                      ? KansoStatusKind.good
                                                      : KansoStatusKind.neutral),
                                            ),
                                            const SizedBox(width: 6),
                                            Flexible(
                                              child: Text(
                                                e.outboundLabel,
                                                maxLines: 1,
                                                overflow: TextOverflow.ellipsis,
                                                style: KansoTypography
                                                    .bodySecondary(
                                                  t.textTertiary,
                                                ).copyWith(fontSize: 11),
                                              ),
                                            ),
                                          ],
                                        ),
                                      ],
                                    ),
                                  ),
                                  const SizedBox(width: 10),
                                  Text(
                                    formatKansoBytes(e.bytesUp + e.bytesDown),
                                    style: KansoTypography.codeMono(
                                      isSel ? t.accent : t.textSecondary,
                                    ).copyWith(
                                      fontSize: 11.5,
                                      fontWeight: FontWeight.w600,
                                    ),
                                  ),
                                ],
                              ),
                            ),
                          );
                        },
                      ),
                    )),
        ),
      ],
    );

    final totalMix = (proxyCount + directCount + rejectCount).clamp(1, 1 << 30);
    final rightDashboard = ListView(
      padding: const EdgeInsets.only(bottom: 104),
      children: <Widget>[
        // Capture KPI Overview Strip
        KansoSolidCard(
          padding: const EdgeInsets.all(KansoSpacing.s16),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              Row(
                children: <Widget>[
                  Icon(Icons.radar_rounded, size: 15, color: t.accent),
                  const SizedBox(width: 6),
                  Text(
                    '观测概览',
                    style: KansoTypography.bodySecondary(t.textPrimary)
                        .copyWith(fontWeight: FontWeight.w600, fontSize: 13),
                  ),
                  const Spacer(),
                  KansoRuleChip(
                    label: state.captureActive ? '抓包已开启' : '抓包已关闭',
                    tone: state.captureActive
                        ? KansoStatusKind.good
                        : KansoStatusKind.neutral,
                  ),
                ],
              ),
              const SizedBox(height: KansoSpacing.s12),
              Row(
                children: <Widget>[
                  Expanded(
                    child: _MiniKpi(
                      label: '活跃连接',
                      value: '${state.activeConns}',
                      sub: '累计 ${state.timelineEvents.length}',
                    ),
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: _MiniKpi(
                      label: '代理命中',
                      value: '$proxyCount',
                      sub: 'PROXY',
                    ),
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: _MiniKpi(
                      label: 'DNS 查询',
                      value: '${state.dnsTotalQueries}',
                      sub: '缓存命中 $dnsCacheRate',
                    ),
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: _MiniKpi(
                      label: '拦截次数',
                      value: '$rejectCount',
                      sub: 'REJECT',
                    ),
                  ),
                ],
              ),
            ],
          ),
        ),
        const SizedBox(height: KansoSpacing.s12),

        // Throughput + Routing Mix
        IntrinsicHeight(
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              Expanded(
                child: KansoSolidCard(
                  padding: const EdgeInsets.all(KansoSpacing.s16),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        '实时吞吐',
                        style: KansoTypography.bodySecondary(t.textSecondary)
                            .copyWith(fontSize: 12.5, fontWeight: FontWeight.w600),
                      ),
                      const SizedBox(height: 10),
                      KansoLiveSpeedChart(
                        uploadSamples: state.speedHistoryUp,
                        downloadSamples: state.speedHistoryDown,
                        height: 64,
                      ),
                      const SizedBox(height: 6),
                      Text(
                        '${state.downBps == null ? '—' : formatKansoRate(state.downBps)}   ·   ↓ ${formatKansoBytes(state.totalDownBytes)}   ↑ ${formatKansoBytes(state.totalUpBytes)}',
                        style: KansoTypography.codeMono(t.textTertiary)
                            .copyWith(fontSize: 11),
                      ),
                    ],
                  ),
                ),
              ),
              const SizedBox(width: KansoSpacing.s12),
              Expanded(
                child: KansoSolidCard(
                  padding: const EdgeInsets.all(KansoSpacing.s16),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        '分流构成',
                        style: KansoTypography.bodySecondary(t.textSecondary)
                            .copyWith(fontSize: 12.5, fontWeight: FontWeight.w600),
                      ),
                      const SizedBox(height: 12),
                      ClipRRect(
                        borderRadius: BorderRadius.circular(KansoRadii.pill),
                        child: LinearProgressIndicator(
                          minHeight: 6,
                          value: state.timelineEvents.isEmpty
                              ? 0
                              : proxyCount / totalMix,
                          backgroundColor: t.surfaceSubtle,
                          color: t.accent,
                        ),
                      ),
                      const SizedBox(height: 10),
                      Wrap(
                        spacing: 10,
                        children: <Widget>[
                          Text(
                            '代理 $proxyCount',
                            style: KansoTypography.codeMono(t.accent)
                                .copyWith(fontSize: 11.5),
                          ),
                          Text(
                            '直连 $directCount',
                            style: KansoTypography.codeMono(t.statusGood)
                                .copyWith(fontSize: 11.5),
                          ),
                          Text(
                            '拦截 $rejectCount',
                            style: KansoTypography.codeMono(t.statusError)
                                .copyWith(fontSize: 11.5),
                          ),
                        ],
                      ),
                    ],
                  ),
                ),
              ),
            ],
          ),
        ),
        const SizedBox(height: KansoSpacing.s12),

        // Selected Event Waterfall Detail (if any)
        if (_selectedEvent != null) ...<Widget>[
          KansoSolidCard(
            padding: const EdgeInsets.all(KansoSpacing.s16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  _selectedEvent!.targetDisplay,
                  style: KansoTypography.titleSection(t.textPrimary),
                ),
                const SizedBox(height: 6),
                Text(
                  _selectedEvent!.archivedGen
                      ? '历史版本规则已归档 (gen ${_selectedEvent!.compileGen})'
                      : (_selectedEvent!.ruleRawText ?? '无命中规则'),
                  style: KansoTypography.codeMono(t.textSecondary),
                ),
                const SizedBox(height: KansoSpacing.s12),
                KansoTimelineWaterfall(stages: _selectedEvent!.stages),
              ],
            ),
          ),
          const SizedBox(height: KansoSpacing.s12),
        ],

        // Hot Hosts Table
        KansoSolidCard(
          padding: const EdgeInsets.all(KansoSpacing.s16),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              Row(
                children: <Widget>[
                  Icon(Icons.dns_outlined, size: 15, color: t.accent),
                  const SizedBox(width: 6),
                  Text(
                    '热点主机',
                    style: KansoTypography.bodySecondary(t.textPrimary)
                        .copyWith(fontWeight: FontWeight.w600, fontSize: 13),
                  ),
                  const Spacer(),
                  KansoFilterPill(
                    label: '按次数',
                    selected: !_sortHostsByBytes,
                    onTap: () => setState(() => _sortHostsByBytes = false),
                  ),
                  const SizedBox(width: 6),
                  KansoFilterPill(
                    label: '按流量',
                    selected: _sortHostsByBytes,
                    onTap: () => setState(() => _sortHostsByBytes = true),
                  ),
                ],
              ),
              const SizedBox(height: KansoSpacing.s12),
              if (topHosts.isEmpty)
                Padding(
                  padding: const EdgeInsets.symmetric(vertical: 28),
                  child: Center(
                    child: Text(
                      '暂无热点主机统计',
                      style: KansoTypography.bodySecondary(t.textTertiary),
                    ),
                  ),
                )
              else
                for (final entry in topHosts.take(8))
                  Padding(
                    padding: const EdgeInsets.symmetric(vertical: 7),
                    child: Row(
                      children: <Widget>[
                        Expanded(
                          flex: 3,
                          child: Text(
                            entry.key,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: KansoTypography.codeMono(t.textPrimary)
                                .copyWith(fontSize: 12),
                          ),
                        ),
                        Expanded(
                          flex: 2,
                          child: Text(
                            entry.value.outbound,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: KansoTypography.bodySecondary(t.accent)
                                .copyWith(fontSize: 12),
                          ),
                        ),
                        SizedBox(
                          width: 48,
                          child: Text(
                            '${entry.value.count}',
                            textAlign: TextAlign.right,
                            style: KansoTypography.codeMono(t.textSecondary)
                                .copyWith(fontSize: 12),
                          ),
                        ),
                        SizedBox(
                          width: 72,
                          child: Text(
                            formatKansoBytes(entry.value.bytes),
                            textAlign: TextAlign.right,
                            style: KansoTypography.codeMono(t.textSecondary)
                                .copyWith(fontSize: 12),
                          ),
                        ),
                      ],
                    ),
                  ),
            ],
          ),
        ),
      ],
    );

    if (!isWide) {
      return Padding(
        padding: const EdgeInsets.symmetric(horizontal: KansoSpacing.s24),
        child: leftPane,
      );
    }

    return Padding(
      padding: const EdgeInsets.fromLTRB(
        KansoSpacing.s24,
        0,
        KansoSpacing.s24,
        0,
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          SizedBox(width: 310, child: leftPane),
          const SizedBox(width: KansoSpacing.s16),
          Expanded(child: rightDashboard),
        ],
      ),
    );
  }

  Widget _buildRanking(BuildContext context, KansoAppState state) {
    final t = context.kanso;
    final notifier = ref.read(kansoAppProvider.notifier);
    final isIos = !kIsWeb && Platform.isIOS;
    final rep = state.trafficReport;

    final hasReport = rep != null && rep.entries.isNotEmpty;
    final now = DateTime.now();
    final windowCutoff = switch (state.statsWindow) {
      KansoStatsWindow.day => DateTime(now.year, now.month, now.day),
      KansoStatsWindow.week => now.subtract(const Duration(days: 7)),
      KansoStatsWindow.month => now.subtract(const Duration(days: 30)),
    };
    final windowCutoffHour = windowCutoff.millisecondsSinceEpoch ~/ 3600000;
    final windowBuckets = state.hourlyBuckets
        .where((h) => h.hourBucket >= windowCutoffHour)
        .toList(growable: false);
    final windowUpBytes = windowBuckets.fold<int>(0, (a, h) => a + h.bytesUp);
    final windowDownBytes =
        windowBuckets.fold<int>(0, (a, h) => a + h.bytesDown);
    final windowBucketTotal = windowUpBytes + windowDownBytes;
    final totalBytes = (rep?.currentTotalBytes ?? 0) > 0
        ? rep!.currentTotalBytes
        : windowBucketTotal;

    // Build real fallback aggregates from persisted timeline events.
    List<KansoTrafficRow> aggregateBy(String? Function(KansoTimelineRow e) keyOf) {
      final map = <String, ({int up, int down, int conns, int blocked})>{};
      for (final e in state.timelineEvents) {
        final rawKey = keyOf(e)?.trim();
        if (rawKey == null || rawKey.isEmpty) continue;
        final cur = map[rawKey];
        final isBlocked = e.action.toUpperCase() == 'REJECT' ? 1 : 0;
        if (cur == null) {
          map[rawKey] = (
            up: e.bytesUp,
            down: e.bytesDown,
            conns: 1,
            blocked: isBlocked,
          );
        } else {
          map[rawKey] = (
            up: cur.up + e.bytesUp,
            down: cur.down + e.bytesDown,
            conns: cur.conns + 1,
            blocked: cur.blocked + isBlocked,
          );
        }
      }
      final rows = <KansoTrafficRow>[
        for (final entry in map.entries)
          KansoTrafficRow(
            key: entry.key,
            bytesUp: entry.value.up,
            bytesDown: entry.value.down,
            connCount: entry.value.conns,
            blockedCount: entry.value.blocked,
          ),
      ]..sort(
          (a, b) => (b.bytesUp + b.bytesDown).compareTo(a.bytesUp + a.bytesDown),
        );
      return rows;
    }

    List<KansoTrafficRow> sortedLedger(Map<String, KansoTrafficRow> ledger) {
      final rows = ledger.values.toList(growable: false)
        ..sort(
          (a, b) => (b.bytesUp + b.bytesDown).compareTo(a.bytesUp + a.bytesDown),
        );
      return rows;
    }

    final fallbackDomains = state.domainTrafficTotals.isNotEmpty
        ? sortedLedger(state.domainTrafficTotals)
        : aggregateBy((e) => e.targetDisplay);
    final fallbackNodes = state.nodeTrafficTotals.isNotEmpty
        ? sortedLedger(state.nodeTrafficTotals)
        : aggregateBy((e) => e.outboundLabel);
    final fallbackProcesses = state.appTrafficTotals.isNotEmpty
        ? sortedLedger(state.appTrafficTotals)
        : aggregateBy((e) => e.processName);

    final double proxyRatio;
    if (hasReport && rep.currentTotalBytes > 0) {
      proxyRatio = (rep.entries
                  .where((e) => e.key.toUpperCase() != 'DIRECT')
                  .fold<int>(0, (a, b) => a + b.bytesUp + b.bytesDown) /
              rep.currentTotalBytes)
          .clamp(0.0, 1.0);
    } else {
      final eventTotal = state.timelineEvents.fold<int>(
        0,
        (a, e) => a + e.bytesUp + e.bytesDown,
      );
      if (eventTotal > 0) {
        final proxyEventBytes = state.timelineEvents
            .where((e) => e.action.toUpperCase() == 'PROXY')
            .fold<int>(0, (a, e) => a + e.bytesUp + e.bytesDown);
        proxyRatio = (proxyEventBytes / eventTotal).clamp(0.0, 1.0);
      } else {
        proxyRatio = 0.0;
      }
    }

    final windowTitle = switch (state.statsWindow) {
      KansoStatsWindow.day => '今天',
      KansoStatsWindow.week => '最近 7 天',
      KansoStatsWindow.month => '最近 30 天',
    };

    return ListView(
      padding: const EdgeInsets.fromLTRB(
        KansoSpacing.s24,
        0,
        KansoSpacing.s24,
        104,
      ),
      children: <Widget>[
        Row(
          children: <Widget>[
            SizedBox(
              width: 196,
              child: KansoSegmentedPill<KansoStatsWindow>(
                items: const <KansoSegmentItem<KansoStatsWindow>>[
                  KansoSegmentItem(value: KansoStatsWindow.day, label: '日'),
                  KansoSegmentItem(value: KansoStatsWindow.week, label: '周'),
                  KansoSegmentItem(value: KansoStatsWindow.month, label: '月'),
                ],
                selected: state.statsWindow,
                onChanged: (w) => notifier.setStatsFilter(window: w),
                motionTier: state.settings.motionTier,
                height: 34,
              ),
            ),
            const Spacer(),
            Text(
              hasReport
                  ? '数据源：私有 xo-stats.db'
                  : '数据源：本地持久化历史（${state.timelineEvents.length} 条请求）',
              style: KansoTypography.bodySecondary(t.textTertiary)
                  .copyWith(fontSize: 12),
            ),
          ],
        ),
        const SizedBox(height: KansoSpacing.s16),

        // Hero Analytics Card (Mesh Aura + Border Beam + Radial Tick Gauge + Bar Chart)
        KansoSolidCard(
          padding: EdgeInsets.zero,
          glowColor: t.accent,
          enableBorderBeam: totalBytes > 0,
          child: KansoMeshAuraBackground(
            active: totalBytes > 0,
            tint: t.accent,
            motionTier: state.settings.motionTier,
            child: Padding(
              padding: const EdgeInsets.all(KansoSpacing.s20),
              child: LayoutBuilder(
            builder: (context, constraints) {
              final sideBySide = constraints.maxWidth >= 680;
              final leftSummary = Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Text(
                    windowTitle,
                    style: KansoTypography.titleSection(t.textPrimary),
                  ),
                  const SizedBox(height: 14),
                  Row(
                    children: <Widget>[
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: <Widget>[
                            KansoSplitMetric(
                              formatted: totalBytes == 0
                                  ? '0 B'
                                  : formatKansoBytes(totalBytes),
                              valueSize: 30,
                              unitSize: 13,
                            ),
                            const SizedBox(height: 4),
                            Text(
                              '↓ ${formatKansoBytes(windowDownBytes)}   ↑ ${formatKansoBytes(windowUpBytes)}',
                              style: KansoTypography.codeMono(t.textSecondary)
                                  .copyWith(fontSize: 12),
                            ),
                          ],
                        ),
                      ),
                      KansoRadialRingGauge(
                        ratio: proxyRatio,
                        label: '代理',
                        size: 76,
                      ),
                    ],
                  ),
                  const SizedBox(height: 16),
                  Row(
                    children: <Widget>[
                      Expanded(
                        child: _MiniKpi(
                          label: '代理流量',
                          value: formatKansoBytes(
                            (totalBytes * proxyRatio).round(),
                          ),
                          sub: 'PROXY',
                        ),
                      ),
                      const SizedBox(width: 10),
                      Expanded(
                        child: _MiniKpi(
                          label: '直连流量',
                          value: formatKansoBytes(
                            totalBytes - (totalBytes * proxyRatio).round(),
                          ),
                          sub: 'DIRECT',
                        ),
                      ),
                    ],
                  ),
                ],
              );

              final hasLiveBuckets = windowBuckets.isNotEmpty;
              final bucketByHour = <int, KansoHourlyBucket>{
                for (final b in windowBuckets) b.hourBucket: b,
              };
              final List<KansoEvilBarPoint> barPoints;
              if (state.statsWindow == KansoStatsWindow.day) {
                // Continuous 24-hour axis for Today (00:00..23:00)
                final startOfDay = DateTime(now.year, now.month, now.day);
                final startHour = startOfDay.millisecondsSinceEpoch ~/ 3600000;
                barPoints = <KansoEvilBarPoint>[
                  for (var h = 0; h < 24; h++)
                    () {
                      final b = bucketByHour[startHour + h];
                      return KansoEvilBarPoint(
                        label: '${h.toString().padLeft(2, '0')}:00',
                        download: (b?.bytesDown ?? 0).toDouble(),
                        upload: (b?.bytesUp ?? 0).toDouble(),
                      );
                    }(),
                ];
              } else {
                // Continuous 7-day (周) or 30-day (月) calendar axis (MM/DD)
                final totalDays =
                    state.statsWindow == KansoStatsWindow.week ? 7 : 30;
                final todayStart = DateTime(now.year, now.month, now.day);
                barPoints = <KansoEvilBarPoint>[
                  for (var d = totalDays - 1; d >= 0; d--)
                    () {
                      final dayStart = todayStart.subtract(Duration(days: d));
                      final dayStartHr =
                          dayStart.millisecondsSinceEpoch ~/ 3600000;
                      var downSum = 0;
                      var upSum = 0;
                      for (var h = 0; h < 24; h++) {
                        final b = bucketByHour[dayStartHr + h];
                        if (b != null) {
                          downSum += b.bytesDown;
                          upSum += b.bytesUp;
                        }
                      }
                      return KansoEvilBarPoint(
                        label:
                            '${dayStart.month.toString().padLeft(2, '0')}/${dayStart.day.toString().padLeft(2, '0')}',
                        download: downSum.toDouble(),
                        upload: upSum.toDouble(),
                      );
                    }(),
                ];
              }
              final rightChart = SizedBox(
                height: 196,
                child: !hasLiveBuckets && (rep == null || rep.entries.isEmpty)
                    ? Center(
                        child: Text(
                          '暂无分时段统计柱图',
                          style: KansoTypography.bodySecondary(t.textTertiary),
                        ),
                      )
                    : KansoEvilBarChart(
                        points: barPoints,
                        height: 196,
                        downloadColor: t.chartDownload,
                        uploadColor: t.chartUpload,
                        formatValue: (v) => formatKansoBytes(v.round()),
                      ),
              );

              if (!sideBySide) {
                return Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: <Widget>[
                    leftSummary,
                    const SizedBox(height: KansoSpacing.s16),
                    rightChart,
                  ],
                );
              }
              return Row(
                crossAxisAlignment: CrossAxisAlignment.center,
                children: <Widget>[
                  SizedBox(width: 280, child: leftSummary),
                  const SizedBox(width: KansoSpacing.s24),
                  Expanded(child: rightChart),
                ],
              );
            },
          ),
            ),
          ),
        ),
        const SizedBox(height: KansoSpacing.s16),

        // 3-Column Breakdown Row (`应用` hidden on iOS)
        LayoutBuilder(
          builder: (context, constraints) {
            final cards = <Widget>[
              if (!isIos)
                _BreakdownCard(
                  title: '应用',
                  entries: (hasReport &&
                          state.statsDimension == KansoStatsDimension.process)
                      ? rep.entries
                      : fallbackProcesses,
                  emptyHint: '产生真实流量后按进程聚合',
                ),
              _BreakdownCard(
                title: '域名',
                entries: (hasReport &&
                        state.statsDimension == KansoStatsDimension.domain)
                    ? rep.entries
                    : fallbackDomains,
                emptyHint: '产生真实流量后按域名聚合',
              ),
              _BreakdownCard(
                title: '节点',
                entries: (hasReport &&
                        state.statsDimension == KansoStatsDimension.node)
                    ? rep.entries
                    : fallbackNodes,
                emptyHint: '产生真实流量后按节点聚合',
              ),
            ];
            if (constraints.maxWidth < 700) {
              return Column(
                children: <Widget>[
                  for (var i = 0; i < cards.length; i++) ...<Widget>[
                    cards[i],
                    if (i < cards.length - 1)
                      const SizedBox(height: KansoSpacing.s12),
                  ],
                ],
              );
            }
            return IntrinsicHeight(
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: <Widget>[
                  for (var i = 0; i < cards.length; i++) ...<Widget>[
                    Expanded(child: cards[i]),
                    if (i < cards.length - 1)
                      const SizedBox(width: KansoSpacing.s12),
                  ],
                ],
              ),
            );
          },
        ),
      ],
    );
  }

  Widget _buildSimulator(BuildContext context, KansoAppState state) {
    final t = context.kanso;
    final sim = state.lastSimResult;
    return ListView(
      padding: const EdgeInsets.fromLTRB(
        KansoSpacing.s24,
        0,
        KansoSpacing.s24,
        104,
      ),
      children: <Widget>[
        KansoSolidCard(
          padding: const EdgeInsets.all(KansoSpacing.s20),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              Text(
                '直调 xo-router::evaluate()',
                style: KansoTypography.titleSection(t.textPrimary),
              ),
              const SizedBox(height: KansoSpacing.s4),
              Text(
                '与真实转发共用同一求值器，不在 Dart 端重写简化匹配逻辑。',
                style: KansoTypography.bodySecondary(t.textSecondary),
              ),
              const SizedBox(height: KansoSpacing.s16),
              TextField(
                controller: _hostCtrl,
                decoration: const InputDecoration(
                  labelText: '目标域名 (host)',
                  border: OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: KansoSpacing.s8),
              TextField(
                controller: _portCtrl,
                keyboardType: TextInputType.number,
                decoration: const InputDecoration(
                  labelText: '目标端口',
                  border: OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: KansoSpacing.s8),
              TextField(
                controller: _overlayCtrl,
                decoration: const InputDecoration(
                  labelText: 'What-If 草稿规则（可选，如 DOMAIN-SUFFIX,example.com,REJECT）',
                  border: OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: KansoSpacing.s12),
              Align(
                alignment: Alignment.centerLeft,
                child: KansoActionButton(
                  label: '执行模拟求值',
                  icon: Icons.play_arrow_rounded,
                  primary: true,
                  onPressed: () async {
                    final binPath = state.lastCompileBinPath;
                    if (binPath == null || binPath.isEmpty) {
                      KansoToast.show(
                        context,
                        message: '尚未编译任何 XORULE 产物，请先导入并编译配置。',
                        tone: KansoStatusKind.warn,
                      );
                      return;
                    }
                    final port = int.tryParse(_portCtrl.text.trim()) ?? 443;
                    final overlay = _overlayCtrl.text.trim().isEmpty
                        ? const <String>[]
                        : <String>[_overlayCtrl.text.trim()];
                    final err = await ref
                        .read(kansoAppProvider.notifier)
                        .runSimulation(
                          runtimeBinPath: binPath,
                          host: _hostCtrl.text.trim(),
                          dstPort: port,
                          network: 'tcp',
                          platform: (!kIsWeb && Platform.isIOS)
                              ? 'ios'
                              : 'windows',
                          overlayRules: overlay,
                        );
                    if (!context.mounted) return;
                    if (err != null) {
                      KansoToast.show(
                        context,
                        message: err,
                        tone: KansoStatusKind.error,
                      );
                    }
                  },
                ),
              ),
            ],
          ),
        ),
        if (sim != null) ...<Widget>[
          const SizedBox(height: KansoSpacing.s12),
          KansoSolidCard(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  'Before → After (gen ${sim.compileGen})',
                  style: KansoTypography.bodySecondary(t.textSecondary),
                ),
                const SizedBox(height: KansoSpacing.s8),
                Text(
                  '${sim.beforeTarget}  →  ${sim.afterTarget}',
                  style: KansoTypography.codeMono(t.textPrimary),
                ),
              ],
            ),
          ),
        ],
      ],
    );
  }
}

class _MiniKpi extends StatelessWidget {
  const _MiniKpi({
    required this.label,
    required this.value,
    required this.sub,
  });

  final String label;
  final String value;
  final String sub;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    return Container(
      padding: const EdgeInsets.all(10),
      decoration: BoxDecoration(
        color: t.surfaceSubtle,
        borderRadius: BorderRadius.circular(KansoRadii.inner),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Text(
            label,
            style: KansoTypography.bodySecondary(t.textTertiary)
                .copyWith(fontSize: 11),
          ),
          const SizedBox(height: 4),
          Text(
            value,
            style: KansoTypography.codeMono(t.textPrimary)
                .copyWith(fontSize: 17, fontWeight: FontWeight.w700),
          ),
          Text(
            sub,
            style: KansoTypography.bodySecondary(t.textTertiary)
                .copyWith(fontSize: 10),
          ),
        ],
      ),
    );
  }
}

class _BreakdownCard extends StatelessWidget {
  const _BreakdownCard({
    required this.title,
    required this.entries,
    required this.emptyHint,
  });

  final String title;
  final List<KansoTrafficRow> entries;
  final String emptyHint;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final maxB = entries.fold<int>(
      1,
      (acc, e) => (e.bytesUp + e.bytesDown) > acc
          ? (e.bytesUp + e.bytesDown)
          : acc,
    );
    return KansoSolidCard(
      padding: const EdgeInsets.all(KansoSpacing.s16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Text(
            title,
            style: KansoTypography.bodySecondary(t.textPrimary)
                .copyWith(fontWeight: FontWeight.w600, fontSize: 13.5),
          ),
          const SizedBox(height: KansoSpacing.s12),
          if (entries.isEmpty)
            Padding(
              padding: const EdgeInsets.symmetric(vertical: 16),
              child: Text(
                emptyHint,
                style: KansoTypography.bodySecondary(t.textTertiary)
                    .copyWith(fontSize: 12),
              ),
            )
          else
            for (final row in entries.take(6)) ...<Widget>[
              Container(
                margin: const EdgeInsets.only(bottom: 8),
                padding: const EdgeInsets.symmetric(
                  horizontal: 12,
                  vertical: 10,
                ),
                decoration: BoxDecoration(
                  color: t.surfaceSubtle,
                  borderRadius: BorderRadius.circular(12),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: <Widget>[
                    Row(
                      children: <Widget>[
                        Expanded(
                          child: Text(
                            row.key,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: KansoTypography.bodySecondary(t.textPrimary)
                                .copyWith(
                              fontSize: 12.5,
                              fontWeight: FontWeight.w500,
                            ),
                          ),
                        ),
                        Text(
                          formatKansoBytes(row.bytesUp + row.bytesDown),
                          style: KansoTypography.codeMono(t.textSecondary)
                              .copyWith(fontSize: 11.5),
                        ),
                      ],
                    ),
                    const SizedBox(height: 7),
                    Container(
                      height: 5,
                      decoration: BoxDecoration(
                        color: t.surface,
                        borderRadius: BorderRadius.circular(KansoRadii.pill),
                      ),
                      child: Align(
                        alignment: Alignment.centerLeft,
                        child: TweenAnimationBuilder<double>(
                          key: ValueKey<String>(
                            '${row.key}_${row.bytesUp + row.bytesDown}_$maxB',
                          ),
                          tween: Tween<double>(
                            begin: MediaQuery.disableAnimationsOf(context)
                                ? ((row.bytesUp + row.bytesDown) / maxB)
                                    .clamp(0.05, 1.0)
                                : 0.0,
                            end: ((row.bytesUp + row.bytesDown) / maxB)
                                .clamp(0.05, 1.0),
                          ),
                          duration: MediaQuery.disableAnimationsOf(context)
                              ? Duration.zero
                              : const Duration(milliseconds: 520),
                          curve: const Cubic(0.16, 1.0, 0.3, 1.0),
                          builder: (context, factor, child) {
                            return FractionallySizedBox(
                              widthFactor: factor.clamp(0.02, 1.0),
                              child: child,
                            );
                          },
                          child: Container(
                            decoration: BoxDecoration(
                              gradient: LinearGradient(
                                colors: <Color>[
                                  t.accent,
                                  t.chartDownload,
                                ],
                              ),
                              borderRadius:
                                  BorderRadius.circular(KansoRadii.pill),
                              boxShadow: <BoxShadow>[
                                BoxShadow(
                                  color: t.accent.withValues(alpha: 0.42),
                                  blurRadius: 6,
                                ),
                              ],
                            ),
                          ),
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ],
        ],
      ),
    );
  }
}
