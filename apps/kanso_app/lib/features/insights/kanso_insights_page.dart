import 'dart:io' show Platform;

import 'package:fl_chart/fl_chart.dart';
import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../design/kanso_design.dart';
import '../../state/kanso_models.dart';
import '../../state/kanso_providers.dart';

enum _InsightsTab { timeline, ranking, simulator }

/// Insights page (`洞察`): Timeline (Master-Detail on Win >= 1080px), Traffic
/// Ranking (`日/周/月`, hides `应用` on iOS), and direct Rule Simulator.
class KansoInsightsPage extends ConsumerStatefulWidget {
  const KansoInsightsPage({super.key, this.initialTab = 0});

  final int initialTab;

  @override
  ConsumerState<KansoInsightsPage> createState() => _KansoInsightsPageState();
}

class _KansoInsightsPageState extends ConsumerState<KansoInsightsPage> {
  late _InsightsTab _tab;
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
                  onChanged: (v) => setState(() => _tab = v),
                  motionTier: state.settings.motionTier,
                  height: 34,
                ),
              ),
            ],
          ),
        ),
        Expanded(
          child: switch (_tab) {
            _InsightsTab.timeline => _buildTimeline(context, state),
            _InsightsTab.ranking => _buildRanking(context, state),
            _InsightsTab.simulator => _buildSimulator(context, state),
          },
        ),
      ],
    );
  }

  Widget _buildTimeline(BuildContext context, KansoAppState state) {
    final t = context.kanso;
    final isWide = MediaQuery.sizeOf(context).width >= 1080;
    final list = state.timelineEvents.isEmpty
        ? const KansoEmptyState(
            icon: Icons.timeline_rounded,
            title: '暂无连接时间线',
            description: '仅在打开此页时按需订阅实时事件，避免后台空转。',
          )
        : ListView.separated(
            padding: const EdgeInsets.fromLTRB(
              KansoSpacing.s20,
              0,
              KansoSpacing.s20,
              104,
            ),
            itemCount: state.timelineEvents.length,
            separatorBuilder: (_, _) => const SizedBox(height: KansoSpacing.s8),
            itemBuilder: (ctx, i) {
              final e = state.timelineEvents[i];
              return KansoSolidCard(
                padding: const EdgeInsets.all(KansoSpacing.s12),
                onTap: () => setState(() => _selectedEvent = e),
                child: Row(
                  children: <Widget>[
                    KansoRuleChip(
                      label: e.action,
                      tone: e.action == 'REJECT'
                          ? KansoStatusKind.error
                          : (e.action == 'DIRECT'
                              ? KansoStatusKind.good
                              : KansoStatusKind.neutral),
                    ),
                    const SizedBox(width: KansoSpacing.s8),
                    Expanded(
                      child: Text(
                        e.targetDisplay,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: KansoTypography.bodyPrimary(t.textPrimary),
                      ),
                    ),
                    Text(
                      formatKansoBytes(e.bytesUp + e.bytesDown),
                      style: KansoTypography.metricInline(t.textSecondary),
                    ),
                  ],
                ),
              );
            },
          );

    if (!isWide) {
      return list;
    }

    return Row(
      children: <Widget>[
        Expanded(flex: 3, child: list),
        VerticalDivider(
          width: KansoRadii.hairlineWidth(context),
          color: t.borderHairline,
        ),
        Expanded(
          flex: 2,
          child: Padding(
            padding: const EdgeInsets.all(KansoSpacing.s20),
            child: _selectedEvent == null
                ? const KansoEmptyState(
                    icon: Icons.touch_app_outlined,
                    title: '选择一条事件',
                    description: '在此查看阶段瀑布条、命中规则原文与 compile_gen 溯源。',
                  )
                : KansoSolidCard(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: <Widget>[
                        Text(
                          _selectedEvent!.targetDisplay,
                          style: KansoTypography.titleSection(t.textPrimary),
                        ),
                        const SizedBox(height: KansoSpacing.s8),
                        Text(
                          _selectedEvent!.archivedGen
                              ? '历史版本规则已归档 (gen ${_selectedEvent!.compileGen})'
                              : (_selectedEvent!.ruleRawText ?? '无命中规则'),
                          style: KansoTypography.codeMono(t.textSecondary),
                        ),
                        const SizedBox(height: KansoSpacing.s16),
                        KansoTimelineWaterfall(stages: _selectedEvent!.stages),
                      ],
                    ),
                  ),
          ),
        ),
      ],
    );
  }

  Widget _buildRanking(BuildContext context, KansoAppState state) {
    final t = context.kanso;
    final notifier = ref.read(kansoAppProvider.notifier);
    final isIos = !kIsWeb && Platform.isIOS;
    final dims = KansoStatsDimension.values
        .where((d) => !(isIos && d == KansoStatsDimension.process))
        .toList(growable: false);
    final rep = state.trafficReport;

    return ListView(
      padding: const EdgeInsets.fromLTRB(
        KansoSpacing.s24,
        0,
        KansoSpacing.s24,
        108,
      ),
      children: <Widget>[
        Wrap(
          spacing: 12,
          runSpacing: 10,
          crossAxisAlignment: WrapCrossAlignment.center,
          alignment: WrapAlignment.spaceBetween,
          children: <Widget>[
            SizedBox(
              width: 180,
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
            Wrap(
              spacing: 6,
              runSpacing: 6,
              children: <Widget>[
                for (final d in dims)
                  _SubtleDimTab(
                    label: _dimLabel(d),
                    selected: state.statsDimension == d,
                    onTap: () => notifier.setStatsFilter(dim: d),
                  ),
              ],
            ),
          ],
        ),
        const SizedBox(height: KansoSpacing.s16),
        if (rep == null || rep.entries.isEmpty)
          const KansoSolidCard(
            padding: EdgeInsets.symmetric(vertical: 56, horizontal: 24),
            child: KansoEmptyState(
              icon: Icons.bar_chart_rounded,
              title: '暂无统计数据',
              description: '当 Xo 内核产生真实统计批文件并入库私有 xo-stats.db 后，将在此展示排行与环比。',
            ),
          )
        else ...<Widget>[
          KansoSolidCard(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                Text(
                  formatKansoBytes(rep.currentTotalBytes),
                  style: KansoTypography.metricHero(t.textPrimary),
                ),
                const SizedBox(height: KansoSpacing.s12),
                SizedBox(
                  height: 180,
                  child: BarChart(
                    BarChartData(
                      gridData: const FlGridData(show: false),
                      borderData: FlBorderData(show: false),
                      titlesData: const FlTitlesData(show: false),
                      barGroups: <BarChartGroupData>[
                        for (var i = 0; i < rep.entries.length; i++)
                          BarChartGroupData(
                            x: i,
                            barRods: <BarChartRodData>[
                              BarChartRodData(
                                toY: (rep.entries[i].bytesUp +
                                        rep.entries[i].bytesDown)
                                    .toDouble(),
                                color: t.chartDownload,
                                width: 14,
                                borderRadius: BorderRadius.circular(4),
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
          for (final row in rep.entries) ...<Widget>[
            KansoSolidCard(
              padding: const EdgeInsets.symmetric(
                horizontal: KansoSpacing.s16,
                vertical: KansoSpacing.s12,
              ),
              child: Row(
                children: <Widget>[
                  Expanded(
                    child: Text(
                      row.key,
                      style: KansoTypography.bodyPrimary(t.textPrimary),
                    ),
                  ),
                  Text(
                    formatKansoBytes(row.bytesUp + row.bytesDown),
                    style: KansoTypography.metricInline(t.textPrimary),
                  ),
                ],
              ),
            ),
            const SizedBox(height: KansoSpacing.s8),
          ],
        ],
      ],
    );
  }

  Widget _buildSimulator(BuildContext context, KansoAppState state) {
    final t = context.kanso;
    final sim = state.lastSimResult;
    return ListView(
      padding: const EdgeInsets.fromLTRB(
        KansoSpacing.s20,
        0,
        KansoSpacing.s20,
        104,
      ),
      children: <Widget>[
        KansoSolidCard(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              Text(
                '直调 xo-router::evaluate()',
                style: KansoTypography.titleSection(t.textPrimary),
              ),
              const SizedBox(height: KansoSpacing.s4),
              Text(
                '与真实转发共用同一求值器，禁止在 Dart 端重写简化匹配逻辑。',
                style: KansoTypography.bodySecondary(t.textSecondary),
              ),
              const SizedBox(height: KansoSpacing.s12),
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
              FilledButton(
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
                  final err =
                      await ref.read(kansoAppProvider.notifier).runSimulation(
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
                child: const Text('执行模拟求值'),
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

  static String _dimLabel(KansoStatsDimension d) => switch (d) {
        KansoStatsDimension.domain => '域名',
        KansoStatsDimension.process => '应用',
        KansoStatsDimension.node => '节点',
        KansoStatsDimension.group => '分组',
        KansoStatsDimension.action => '规则',
      };
}

class _SubtleDimTab extends StatelessWidget {
  const _SubtleDimTab({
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
    return Material(
      color: selected ? t.accentSoft : t.surface,
      borderRadius: BorderRadius.circular(KansoRadii.pill),
      child: InkWell(
        onTap: onTap,
        borderRadius: BorderRadius.circular(KansoRadii.pill),
        child: Container(
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 7),
          decoration: BoxDecoration(
            borderRadius: BorderRadius.circular(KansoRadii.pill),
            border: Border.all(
              color: selected ? t.accent.withValues(alpha: 0.45) : t.borderHairline,
              width: KansoRadii.hairlineWidth(context),
            ),
          ),
          child: Text(
            label,
            style: KansoTypography.bodySecondary(
              selected ? t.accent : t.textSecondary,
            ).copyWith(
              fontSize: 12.5,
              fontWeight: selected ? FontWeight.w600 : FontWeight.w500,
            ),
          ),
        ),
      ),
    );
  }
}
