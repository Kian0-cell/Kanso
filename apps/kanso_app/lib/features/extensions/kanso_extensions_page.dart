import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../design/kanso_design.dart';
import '../../state/kanso_models.dart';
import '../../state/kanso_providers.dart';

enum _ExtensionsTab { mitm, overrides, diagnostics }

/// Extensions page (`扩展`): MITM Modules (honest Phase 7 badge + CA wizard),
/// Override Rules (4 presets + 6 named lanes), and Diagnostics Lab (`xo-echod`).
class KansoExtensionsPage extends ConsumerStatefulWidget {
  const KansoExtensionsPage({super.key});

  @override
  ConsumerState<KansoExtensionsPage> createState() =>
      _KansoExtensionsPageState();
}

class _KansoExtensionsPageState extends ConsumerState<KansoExtensionsPage> {
  _ExtensionsTab _tab = _ExtensionsTab.overrides;
  int _prevTabIdx = 1;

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
              Text('扩展', style: KansoTypography.titlePage(t.textPrimary)),
              SizedBox(
                width: 320,
                child: KansoSegmentedPill<_ExtensionsTab>(
                  items: const <KansoSegmentItem<_ExtensionsTab>>[
                    KansoSegmentItem(
                        value: _ExtensionsTab.mitm, label: 'MITM 模块'),
                    KansoSegmentItem(
                        value: _ExtensionsTab.overrides, label: '覆写规则'),
                    KansoSegmentItem(
                        value: _ExtensionsTab.diagnostics, label: '诊断实验室'),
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
            ],
          ),
        ),
        Expanded(
          child: KansoTabTransition(
            childKey: ValueKey<_ExtensionsTab>(_tab),
            direction: _tab.index >= _prevTabIdx ? 1 : -1,
            motionTier: state.settings.motionTier,
            child: switch (_tab) {
              _ExtensionsTab.mitm => _buildMitm(context, state),
              _ExtensionsTab.overrides => _buildOverrides(context, state),
              _ExtensionsTab.diagnostics => _buildDiagnostics(context, state),
            },
          ),
        ),
      ],
    );
  }

  Widget _buildMitm(BuildContext context, KansoAppState state) {
    final t = context.kanso;
    final supported = state.isSupported('mitm');
    final hint = state.phaseHintOf('mitm', fallback: 'Phase 7');
    return ListView(
      padding: const EdgeInsets.fromLTRB(
        KansoSpacing.s20,
        0,
        KansoSpacing.s20,
        104,
      ),
      children: <Widget>[
        KansoInlineBanner(
          message: supported
              ? 'MITM 引擎已就绪。'
              : 'MITM 模块（Surge / Loon / QX）、rcgen Xo Root CA 与 jaq/rquickjs 沙盒将在 $hint 接入，本页不伪造证书指纹或重写结果。',
          tone: supported ? KansoStatusKind.good : KansoStatusKind.warn,
        ),
        const SizedBox(height: KansoSpacing.s12),
        KansoSettingsGroup(
          title: '根证书与模块管理',
          children: <Widget>[
            KansoSettingsRow(
              title: 'Xo Root CA',
              subtitle: '当前指纹：—',
              trailing: KansoRuleChip(
                label: supported ? '管理' : '待接入 · $hint',
                tone: supported ? KansoStatusKind.good : KansoStatusKind.warn,
              ),
              onTap: () => KansoCaWizardSheet.show(
                context,
                backendAvailable: supported,
                phaseHint: hint,
              ),
            ),
            KansoSettingsRow(
              title: '导入模块 (.sgmodule / .lpx / .snippet)',
              subtitle: '导入含 * 通配解密的模块时将强制二次确认并展示外链域名。',
              onTap: () async {
                final ok = await KansoConfirmDialog.show(
                  context,
                  title: '模块引擎尚未启用',
                  message: '当前版本为 Phase 6 UI 交付，模块编译将在 $hint 接入。',
                  confirmLabel: '知道了',
                  cancelLabel: '关闭',
                );
                if (ok && context.mounted) {
                  KansoToast.show(context, message: '等待 $hint 启用');
                }
              },
            ),
          ],
        ),
        const SizedBox(height: KansoSpacing.s12),
        Text(
          '默认绕过内置 Pinning 应用名单，防止银行/IM 连接中断。',
          style: KansoTypography.bodySecondary(t.textTertiary),
        ),
      ],
    );
  }

  Widget _buildOverrides(BuildContext context, KansoAppState state) {
    final t = context.kanso;
    final notifier = ref.read(kansoAppProvider.notifier);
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
            Text(
              '规则预设',
              style: KansoTypography.labelOverline(t.textTertiary),
            ),
            const Spacer(),
            if (state.connectionState == KansoConnectionVisualState.connected &&
                state.activeGen > 0)
              KansoRuleChip(
                label: state.isHotReloading
                    ? '热重载中…'
                    : 'gen ${state.activeGen} · ${state.ruleCount} 条已编译规则',
                tone: state.isHotReloading
                    ? KansoStatusKind.warn
                    : KansoStatusKind.good,
              ),
          ],
        ),
        const SizedBox(height: KansoSpacing.s8),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: <Widget>[
            for (final preset in KansoRulePreset.values)
              KansoFilterPill(
                label: preset.label,
                icon: state.rulePreset == preset
                    ? Icons.check_circle_rounded
                    : Icons.tune_rounded,
                selected: state.rulePreset == preset,
                onTap: () => notifier.setRulePreset(preset),
              ),
          ],
        ),
        const SizedBox(height: KansoSpacing.s16),
        LayoutBuilder(
          builder: (context, constraints) {
            final cols = constraints.maxWidth >= 820 ? 2 : 1;
            const gap = 12.0;
            final cardW = cols == 1
                ? constraints.maxWidth
                : (constraints.maxWidth - gap) / 2;
            return Wrap(
              spacing: gap,
              runSpacing: gap,
              children: <Widget>[
                for (var i = 0; i < KansoOverrideLane.values.length; i++)
                  SizedBox(
                    width: cardW,
                    child: KansoEntranceTransition(
                      index: i,
                      motionTier: state.settings.motionTier,
                      child: _LaneCard(
                        lane: KansoOverrideLane.values[i],
                        priorityIndex: i + 1,
                        items: state.overrideRules
                            .where((r) => r.lane == KansoOverrideLane.values[i])
                            .toList(growable: false),
                        onAdd: () =>
                            _openAddRuleSheet(KansoOverrideLane.values[i]),
                        onRemove: notifier.removeOverrideRule,
                      ),
                    ),
                  ),
              ],
            );
          },
        ),
      ],
    );
  }

  void _openAddRuleSheet(KansoOverrideLane lane) {
    final ctrl = TextEditingController();
    KansoInsetSheet.show<void>(
      context,
      title: '添加规则至 ${lane.label}',
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          TextField(
            controller: ctrl,
            decoration: const InputDecoration(
              hintText: '例如 DOMAIN-SUFFIX,example.com,DIRECT',
              border: OutlineInputBorder(),
            ),
          ),
          const SizedBox(height: KansoSpacing.s12),
          FilledButton(
            onPressed: () {
              ref.read(kansoAppProvider.notifier).addOverrideRule(lane, ctrl.text);
              Navigator.of(context).pop();
            },
            child: const Text('添加到泳道'),
          ),
        ],
      ),
    ).whenComplete(() {
      WidgetsBinding.instance.addPostFrameCallback((_) => ctrl.dispose());
    });
  }

  Widget _buildDiagnostics(BuildContext context, KansoAppState state) {
    return ListView(
      padding: const EdgeInsets.fromLTRB(
        KansoSpacing.s20,
        0,
        KansoSpacing.s20,
        104,
      ),
      children: <Widget>[
        KansoSettingsGroup(
          title: '诊断实验室',
          footer: '未连接真实 xo-echod 服务前不展示伪造指纹或测速曲线。',
          children: <Widget>[
            KansoSettingsRow(
              title: 'JA4 指纹自检',
              subtitle: 'JA4：— · X25519MLKEM768：—',
              trailing: const KansoRuleChip(label: 'xo-cli ja4-check'),
              onTap: () => KansoToast.show(
                context,
                message: '请先配置 xo-echod 地址或运行 xo-cli ja4-check',
              ),
            ),
            const KansoSettingsRow(
              title: 'NAT 类型检测 (RFC 5780)',
              subtitle: '结果：—（单 IP 服务端诚实降级 single_ip_partial）',
            ),
            const KansoSettingsRow(
              title: 'Canary DNS 泄漏体检',
              subtitle: '状态：未检测',
            ),
            const KansoSettingsRow(
              title: '多传输串行 A/B 测速',
              subtitle: '当前无可用对比记录',
            ),
          ],
        ),
      ],
    );
  }
}

class _LaneCard extends StatelessWidget {
  const _LaneCard({
    required this.lane,
    required this.priorityIndex,
    required this.items,
    required this.onAdd,
    required this.onRemove,
  });

  final KansoOverrideLane lane;
  final int priorityIndex;
  final List<KansoOverrideRuleItem> items;
  final VoidCallback onAdd;
  final ValueChanged<String> onRemove;

  String get _purpose => switch (lane) {
        KansoOverrideLane.emergencyTop => '最高优先级，优先于所有预设与订阅规则',
        KansoOverrideLane.globalPrepend => '全局生效的前置分流规则',
        KansoOverrideLane.profilePrepend => '仅对当前订阅配置生效的前置规则',
        KansoOverrideLane.upstreamBase => '补充或覆盖订阅基础规则段',
        KansoOverrideLane.preMatchAppend => '在最终兜底之前追加匹配',
        KansoOverrideLane.finalFallback => '未命中任何规则时的默认出口策略',
      };

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    return KansoSolidCard(
      padding: const EdgeInsets.all(KansoSpacing.s16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Row(
            children: <Widget>[
              Container(
                width: 24,
                height: 24,
                alignment: Alignment.center,
                decoration: ShapeDecoration(
                  color: items.isNotEmpty ? t.accentSoft : t.surfaceSubtle,
                  shape: KansoShapes.squircle(8),
                ),
                child: Text(
                  'L$priorityIndex',
                  style: KansoTypography.codeMono(
                    items.isNotEmpty ? t.accent : t.textTertiary,
                  ).copyWith(fontSize: 10.5, fontWeight: FontWeight.w700),
                ),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      lane.label,
                      style: KansoTypography.bodyPrimary(t.textPrimary)
                          .copyWith(fontSize: 13.5, fontWeight: FontWeight.w600),
                    ),
                    Text(
                      _purpose,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: KansoTypography.bodySecondary(t.textTertiary)
                          .copyWith(fontSize: 11),
                    ),
                  ],
                ),
              ),
              const SizedBox(width: 8),
              KansoFilterPill(
                label: '添加',
                icon: Icons.add_rounded,
                count: items.isEmpty ? null : items.length,
                selected: false,
                onTap: onAdd,
              ),
            ],
          ),
          if (items.isEmpty)
            Padding(
              padding: const EdgeInsets.only(top: 10),
              child: Text(
                '暂无自定义覆写规则',
                style: KansoTypography.bodySecondary(t.textTertiary)
                    .copyWith(fontSize: 11.5),
              ),
            )
          else ...<Widget>[
            const SizedBox(height: 10),
            Divider(height: 1, color: t.borderHairline),
            for (final item in items)
              Padding(
                padding: const EdgeInsets.only(top: 8),
                child: Row(
                  children: <Widget>[
                    Expanded(
                      child: Text(
                        item.ruleText,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: KansoTypography.codeMono(t.textSecondary)
                            .copyWith(fontSize: 12),
                      ),
                    ),
                    const SizedBox(width: 8),
                    KansoRuleChip(
                      label: item.status == 'Applied' ? '已生效' : item.status,
                      tone: item.status == 'Applied'
                          ? KansoStatusKind.good
                          : KansoStatusKind.warn,
                    ),
                    IconButton(
                      iconSize: 15,
                      visualDensity: VisualDensity.compact,
                      onPressed: () => onRemove(item.id),
                      icon: Icon(Icons.close_rounded, color: t.textTertiary),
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
