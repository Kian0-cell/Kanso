import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../design/kanso_design.dart';
import '../../state/kanso_models.dart';
import '../../state/kanso_providers.dart';

/// Settings page (`设置`): complete 7 groups from ARCHITECTURE.md §10.3.
/// Windows uses a `200px` left anchor nav + `<= 680px` right form column.
class KansoSettingsPage extends ConsumerStatefulWidget {
  const KansoSettingsPage({super.key});

  @override
  ConsumerState<KansoSettingsPage> createState() => _KansoSettingsPageState();
}

class _KansoSettingsPageState extends ConsumerState<KansoSettingsPage> {
  int _selectedGroup = 0;

  static const List<(String, IconData)> _groupDefs = <(String, IconData)>[
    ('连接与抗审查', Icons.bolt_rounded),
    ('网络、DNS 与防泄漏', Icons.shield_outlined),
    ('自动化与场景', Icons.auto_awesome_outlined),
    ('外观、材质与动效', Icons.palette_outlined),
    ('MITM 与安全', Icons.security_rounded),
    ('同步与数据', Icons.cloud_sync_outlined),
    ('桌面集成与关于', Icons.desktop_windows_outlined),
  ];

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final state = ref.watch(kansoAppProvider);
    final isWide = MediaQuery.sizeOf(context).width >= 820;

    final groups = _buildGroups(context, state);

    if (!isWide) {
      return ListView(
        padding: const EdgeInsets.fromLTRB(
          KansoSpacing.s20,
          KansoSpacing.s16,
          KansoSpacing.s20,
          104,
        ),
        children: <Widget>[
          Text('设置', style: KansoTypography.titlePage(t.textPrimary)),
          const SizedBox(height: KansoSpacing.s16),
          for (final g in groups) ...<Widget>[
            g,
            const SizedBox(height: KansoSpacing.s16),
          ],
        ],
      );
    }

    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        SizedBox(
          width: KansoSpacing.settingsNavWidth + 16,
          child: ListView(
            padding: const EdgeInsets.fromLTRB(
              KansoSpacing.s20,
              KansoSpacing.s20,
              KansoSpacing.s12,
              KansoSpacing.s20,
            ),
            children: <Widget>[
              Text('设置', style: KansoTypography.titlePage(t.textPrimary)),
              const SizedBox(height: KansoSpacing.s16),
              for (var i = 0; i < _groupDefs.length; i++)
                _SettingsNavTile(
                  icon: _groupDefs[i].$2,
                  label: _groupDefs[i].$1,
                  selected: _selectedGroup == i,
                  onTap: () => setState(() => _selectedGroup = i),
                ),
            ],
          ),
        ),
        VerticalDivider(
          width: KansoRadii.hairlineWidth(context),
          color: t.borderHairline,
        ),
        Expanded(
          child: Align(
            alignment: Alignment.topLeft,
            child: ConstrainedBox(
              constraints: const BoxConstraints(
                maxWidth: KansoSpacing.settingsFormMaxWidth,
              ),
              child: AnimatedSwitcher(
                duration: KansoMotion.effectiveDuration(
                  context,
                  KansoMotion.durationTab,
                  tier: state.settings.motionTier,
                ),
                switchInCurve: KansoMotion.curveEaseOut,
                child: ListView(
                  key: ValueKey<int>(_selectedGroup),
                  padding: const EdgeInsets.all(KansoSpacing.s24),
                  children: <Widget>[
                    KansoEntranceTransition(
                      index: 0,
                      motionTier: state.settings.motionTier,
                      child: groups[_selectedGroup],
                    ),
                  ],
                ),
              ),
            ),
          ),
        ),
      ],
    );
  }

  List<Widget> _buildGroups(BuildContext context, KansoAppState state) {
    final s = state.settings;
    final notifier = ref.read(kansoAppProvider.notifier);
    final storage = state.storageInfo;
    final syncSupported = state.isSupported('e2ee_sync');

    return <Widget>[
      // 1. 连接与抗审查
      KansoSettingsGroup(
        title: '1. 连接与抗审查',
        children: <Widget>[
          KansoSettingsRow(
            title: '传输档位',
            effect: KansoSettingEffect.hotReload,
            trailing: SizedBox(
              width: 196,
              child: KansoSegmentedPill<KansoTransportPreset>(
                height: 32,
                items: const <KansoSegmentItem<KansoTransportPreset>>[
                  KansoSegmentItem(
                    value: KansoTransportPreset.balanced,
                    label: '均衡',
                  ),
                  KansoSegmentItem(
                    value: KansoTransportPreset.fast,
                    label: '高速',
                  ),
                  KansoSegmentItem(
                    value: KansoTransportPreset.stealth,
                    label: '隐蔽',
                  ),
                ],
                selected: s.transportPreset,
                onChanged: (v) => notifier.updateSettings(
                  (cur) => cur.copyWith(transportPreset: v),
                ),
              ),
            ),
          ),
          KansoSettingsRow(
            title: '回环地址豁免',
            subtitle: '避免本机调试流量误进代理隧道',
            effect: KansoSettingEffect.reconnect,
            trailing: KansoToggleSwitch(
              value: s.loopbackExempt,
              onChanged: (v) => notifier.updateSettings(
                (cur) => cur.copyWith(loopbackExempt: v),
              ),
            ),
          ),
        ],
      ),
      // 2. 网络、DNS 与防泄漏
      KansoSettingsGroup(
        title: '2. 网络、DNS 与防泄漏',
        children: <Widget>[
          KansoSettingsRow(
            title: 'TUN 接管模式',
            subtitle: 'Windows 经 XoHelperService 提权拉起 Wintun',
            effect: KansoSettingEffect.reconnect,
            trailing: KansoToggleSwitch(
              value: s.useTunMode,
              onChanged: (v) => notifier.updateSettings(
                (cur) => cur.copyWith(useTunMode: v),
              ),
            ),
          ),
          KansoSettingsRow(
            title: 'DNS 乐观缓存 (serveStale)',
            effect: KansoSettingEffect.hotReload,
            trailing: KansoToggleSwitch(
              value: s.serveStale,
              onChanged: (v) => notifier.updateSettings(
                (cur) => cur.copyWith(serveStale: v),
              ),
            ),
          ),
          KansoSettingsRow(
            title: '禁用 SMHNR',
            subtitle: '减少 Windows 多宿主并行 DNS 泄漏',
            effect: KansoSettingEffect.reconnect,
            trailing: KansoToggleSwitch(
              value: s.disableSmhnr,
              onChanged: (v) => notifier.updateSettings(
                (cur) => cur.copyWith(disableSmhnr: v),
              ),
            ),
          ),
          KansoSettingsRow(
            title: 'WFP 硬封口 (Kill Switch)',
            effect: KansoSettingEffect.reconnect,
            trailing: KansoToggleSwitch(
              value: s.wfpKillSwitch,
              onChanged: (v) => notifier.updateSettings(
                (cur) => cur.copyWith(wfpKillSwitch: v),
              ),
            ),
          ),
          KansoSettingsRow(
            title: '退出自动清理路由与 DNS',
            trailing: KansoToggleSwitch(
              value: s.cleanupOnExit,
              onChanged: (v) => notifier.updateSettings(
                (cur) => cur.copyWith(cleanupOnExit: v),
              ),
            ),
          ),
        ],
      ),
      // 3. 自动化与场景
      KansoSettingsGroup(
        title: '3. 自动化与场景',
        children: <Widget>[
          KansoSettingsRow(
            title: '开机静默自启 (--minimized)',
            subtitle: 'Windows 经 launch_at_startup 写入启动项',
            trailing: KansoToggleSwitch(
              value: s.launchMinimized,
              onChanged: (v) => notifier.updateSettings(
                (cur) => cur.copyWith(launchMinimized: v),
              ),
            ),
          ),
          KansoSettingsRow(
            title: 'Windows 游戏静默旁路名单',
            subtitle: s.gameBypassList.isEmpty
                ? '未配置（永不参与跨设备同步）'
                : s.gameBypassList.join(', '),
          ),
        ],
      ),
      // 4. 外观、材质与动效
      KansoSettingsGroup(
        title: '4. 外观、材质与动效',
        children: <Widget>[
          KansoSettingsRow(
            title: '主题模式',
            trailing: SizedBox(
              width: 210,
              child: KansoSegmentedPill<ThemeMode>(
                height: 32,
                items: const <KansoSegmentItem<ThemeMode>>[
                  KansoSegmentItem(value: ThemeMode.system, label: '系统'),
                  KansoSegmentItem(value: ThemeMode.light, label: '浅色'),
                  KansoSegmentItem(value: ThemeMode.dark, label: '深色'),
                ],
                selected: s.themeMode,
                onChanged: (v) => notifier.updateSettings(
                  (cur) => cur.copyWith(themeMode: v),
                ),
              ),
            ),
          ),
          KansoSettingsRow(
            title: '强调色',
            trailing: SizedBox(
              width: 210,
              child: KansoSegmentedPill<KansoAccentPreset>(
                height: 32,
                items: const <KansoSegmentItem<KansoAccentPreset>>[
                  KansoSegmentItem(
                    value: KansoAccentPreset.cobalt,
                    label: '钴蓝',
                  ),
                  KansoSegmentItem(
                    value: KansoAccentPreset.graphite,
                    label: '石墨',
                  ),
                  KansoSegmentItem(
                    value: KansoAccentPreset.slateTeal,
                    label: '青灰',
                  ),
                ],
                selected: s.accentPreset,
                onChanged: (v) => notifier.updateSettings(
                  (cur) => cur.copyWith(accentPreset: v),
                ),
              ),
            ),
          ),
          KansoSettingsRow(
            title: '悬浮玻璃质感',
            trailing: SizedBox(
              width: 210,
              child: KansoSegmentedPill<KansoGlassMaterialMode>(
                height: 32,
                items: const <KansoSegmentItem<KansoGlassMaterialMode>>[
                  KansoSegmentItem(
                    value: KansoGlassMaterialMode.auto,
                    label: '自动',
                  ),
                  KansoSegmentItem(
                    value: KansoGlassMaterialMode.refractive,
                    label: '折射',
                  ),
                  KansoSegmentItem(
                    value: KansoGlassMaterialMode.solid,
                    label: '实体',
                  ),
                ],
                selected: s.glassMode,
                onChanged: (v) => notifier.updateSettings(
                  (cur) => cur.copyWith(glassMode: v),
                ),
              ),
            ),
          ),
          KansoSettingsRow(
            title: '动效档位',
            trailing: SizedBox(
              width: 210,
              child: KansoSegmentedPill<KansoMotionTier>(
                height: 32,
                items: const <KansoSegmentItem<KansoMotionTier>>[
                  KansoSegmentItem(
                    value: KansoMotionTier.standard,
                    label: '标准',
                  ),
                  KansoSegmentItem(
                    value: KansoMotionTier.reduced,
                    label: '精简',
                  ),
                  KansoSegmentItem(
                    value: KansoMotionTier.none,
                    label: '无动画',
                  ),
                ],
                selected: s.motionTier,
                onChanged: (v) => notifier.updateSettings(
                  (cur) => cur.copyWith(motionTier: v),
                ),
              ),
            ),
          ),
          KansoSettingsRow(
            title: 'iOS 触感反馈',
            subtitle: 'Windows 桌面端自动静音',
            trailing: KansoToggleSwitch(
              value: s.hapticsEnabled,
              onChanged: (v) => notifier.updateSettings(
                (cur) => cur.copyWith(hapticsEnabled: v),
              ),
            ),
          ),
        ],
      ),
      // 5. MITM 与安全
      KansoSettingsGroup(
        title: '5. MITM 与安全',
        children: <Widget>[
          KansoSettingsRow(
            title: 'Xo Root CA 管理',
            subtitle: 'Fingerprint：—',
            trailing: KansoRuleChip(
              label: state.isSupported('mitm')
                  ? '已就绪'
                  : '待接入 · ${state.phaseHintOf('mitm')}',
              tone: state.isSupported('mitm')
                  ? KansoStatusKind.good
                  : KansoStatusKind.warn,
            ),
            onTap: () => KansoCaWizardSheet.show(
              context,
              backendAvailable: state.isSupported('mitm'),
              phaseHint: state.phaseHintOf('mitm'),
            ),
          ),
          KansoSettingsRow(
            title: '完整抓包自动关闭',
            subtitle: '${s.captureAutoOffMinutes} 分钟',
          ),
          KansoSettingsRow(
            title: 'Pinning 应用默认绕过',
            trailing: KansoToggleSwitch(
              value: s.pinningBypassEnabled,
              onChanged: (v) => notifier.updateSettings(
                (cur) => cur.copyWith(pinningBypassEnabled: v),
              ),
            ),
          ),
        ],
      ),
      // 6. 同步与数据
      KansoSettingsGroup(
        title: '6. 同步与数据',
        children: <Widget>[
          KansoSettingsRow(
            title: '自托管 E2EE 同步',
            subtitle: syncSupported
                ? '不同步 DeviceLocalPolicy'
                : '未配置 / 待 ${state.phaseHintOf('e2ee_sync')} 接入',
            trailing: KansoRuleChip(
              label: syncSupported
                  ? '可用'
                  : '待接入 · ${state.phaseHintOf('e2ee_sync')}',
              tone: syncSupported ? KansoStatusKind.good : KansoStatusKind.warn,
            ),
          ),
          KansoSettingsRow(
            title: '活跃规则源',
            subtitle: s.ruleSourceMirror,
            effect: KansoSettingEffect.hotReload,
          ),
          KansoSettingsRow(
            title: 'xo-meta.db / xo-stats.db 体积',
            subtitle: storage == null
                ? '— / —（尚未初始化私有目录）'
                : '${formatKansoBytes(storage.metaDbBytes)} / ${formatKansoBytes(storage.statsDbBytes)}',
          ),
          KansoSettingsRow(
            title: '本地持久化状态 (kanso_state.json)',
            subtitle:
                '${state.localStoreBytes == null ? '尚未落盘' : formatKansoBytes(state.localStoreBytes!)} · 请求 ${state.timelineEvents.length} · DNS ${state.dnsQueries.length} · 时段 ${state.hourlyBuckets.length}',
            trailing: TextButton(
              onPressed: () async {
                final ok = await KansoConfirmDialog.show(
                  context,
                  title: '清空历史流量与请求记录？',
                  message: '将清空累计流量、峰值速率、最近请求、DNS 查询记录和分时段柱图，不会影响已保存的节点与设置。',
                  confirmLabel: '确认清空',
                  cancelLabel: '取消',
                );
                if (!ok || !context.mounted) return;
                notifier.clearHistory();
                KansoToast.show(
                  context,
                  message: '已清空历史统计与记录',
                  tone: KansoStatusKind.good,
                );
              },
              child: const Text('清空历史'),
            ),
          ),
        ],
      ),
      // 7. 桌面集成与关于
      KansoSettingsGroup(
        title: '7. 桌面集成与关于',
        children: <Widget>[
          KansoSettingsRow(
            title: '本地混合代理端口',
            subtitle: '127.0.0.1:${s.localMixedPort}',
            effect: KansoSettingEffect.reconnect,
          ),
          KansoSettingsRow(
            title: '允许局域网连接',
            effect: KansoSettingEffect.reconnect,
            trailing: KansoToggleSwitch(
              value: s.allowLan,
              onChanged: (v) => notifier.updateSettings(
                (cur) => cur.copyWith(allowLan: v),
              ),
            ),
          ),
          KansoHotkeyRecorderTile(
            title: '全局显隐快捷键',
            shortcutLabel: s.globalHotkey,
            onRecorded: (combo) => notifier.updateSettings(
              (cur) => cur.copyWith(globalHotkey: combo),
            ),
          ),
          KansoSettingsRow(
            title: '关闭窗口时最小化至托盘',
            trailing: KansoToggleSwitch(
              value: s.minimizeToTrayOnClose,
              onChanged: (v) => notifier.updateSettings(
                (cur) => cur.copyWith(minimizeToTrayOnClose: v),
              ),
            ),
          ),
          Padding(
            padding: const EdgeInsets.symmetric(
              horizontal: KansoSpacing.s16,
              vertical: KansoSpacing.s12,
            ),
            child: Row(
              children: <Widget>[
                ClipRRect(
                  borderRadius: BorderRadius.circular(11),
                  child: Image.asset(
                    'assets/icons/kanso_logo_dark.png',
                    width: 44,
                    height: 44,
                  ),
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        'Kanso',
                        style: KansoTypography.titleSection(
                          context.kanso.textPrimary,
                        ),
                      ),
                      Text(
                        'powered by Xo · compile_gen ${state.activeGen} · AGPL-3.0',
                        style: KansoTypography.bodySecondary(
                          context.kanso.textSecondary,
                        ).copyWith(fontSize: 12),
                      ),
                    ],
                  ),
                ),
                ClipRRect(
                  borderRadius: BorderRadius.circular(9),
                  child: Image.asset(
                    'assets/icons/xo_core_badge_dark.png',
                    width: 34,
                    height: 34,
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    ];
  }
}

class _SettingsNavTile extends StatefulWidget {
  const _SettingsNavTile({
    required this.icon,
    required this.label,
    required this.selected,
    required this.onTap,
  });

  final IconData icon;
  final String label;
  final bool selected;
  final VoidCallback onTap;

  @override
  State<_SettingsNavTile> createState() => _SettingsNavTileState();
}

class _SettingsNavTileState extends State<_SettingsNavTile> {
  bool _hovered = false;
  bool _down = false;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final disableAnim = MediaQuery.disableAnimationsOf(context);
    return Padding(
      padding: const EdgeInsets.only(bottom: 3),
      child: MouseRegion(
        cursor: SystemMouseCursors.click,
        onEnter: (_) => setState(() => _hovered = true),
        onExit: (_) => setState(() {
          _hovered = false;
          _down = false;
        }),
        child: GestureDetector(
          behavior: HitTestBehavior.opaque,
          onTapDown: (_) => setState(() => _down = true),
          onTapCancel: () => setState(() => _down = false),
          onTapUp: (_) {
            setState(() => _down = false);
            KansoHaptics.selection();
            widget.onTap();
          },
          child: AnimatedScale(
            scale: (_down && !disableAnim) ? 0.96 : 1.0,
            duration: disableAnim
                ? Duration.zero
                : (_down
                    ? KansoMotion.durationPress
                    : const Duration(milliseconds: 180)),
            curve: _down ? KansoMotion.curveEaseOut : Curves.easeOutBack,
            child: AnimatedContainer(
              duration: disableAnim ? Duration.zero : KansoMotion.durationFast,
              height: 36,
              padding: const EdgeInsets.symmetric(horizontal: 10),
              decoration: BoxDecoration(
                color: widget.selected
                    ? t.accentSoft
                    : (_hovered
                        ? t.surfaceSubtle.withValues(alpha: 0.65)
                        : KansoColors.transparent),
                borderRadius: BorderRadius.circular(KansoRadii.control),
              ),
              child: Row(
                children: <Widget>[
                  AnimatedContainer(
                    duration:
                        disableAnim ? Duration.zero : KansoMotion.durationFast,
                    curve: Curves.easeOutBack,
                    width: 2.5,
                    height: widget.selected ? 16 : 0,
                    margin: const EdgeInsets.only(right: 8),
                    decoration: BoxDecoration(
                      color:
                          widget.selected ? t.accent : KansoColors.transparent,
                      borderRadius: BorderRadius.circular(KansoRadii.pill),
                    ),
                  ),
                  Icon(
                    widget.icon,
                    size: 16,
                    color: widget.selected ? t.accent : t.textSecondary,
                  ),
                  const SizedBox(width: 9),
                  Expanded(
                    child: Text(
                      widget.label,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: KansoTypography.bodySecondary(
                        widget.selected ? t.accent : t.textSecondary,
                      ).copyWith(
                        fontSize: 12.5,
                        fontWeight: widget.selected
                            ? FontWeight.w600
                            : FontWeight.w500,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}
