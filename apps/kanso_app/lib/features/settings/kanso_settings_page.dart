import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../design/kanso_design.dart';
import '../../state/kanso_models.dart';
import '../../state/kanso_providers.dart';

/// Studio-grade redesigned Settings workspace (`设置`):
/// 7 cohesive groups with icon-badged navigation, visual preset pickers
/// (transport mode, theme thumbnails, accent swatches), interactive port editor,
/// and Bento storage telemetry sourced strictly from `context.kanso` tokens.
class KansoSettingsPage extends ConsumerStatefulWidget {
  const KansoSettingsPage({super.key});

  @override
  ConsumerState<KansoSettingsPage> createState() => _KansoSettingsPageState();
}

class _KansoSettingsPageState extends ConsumerState<KansoSettingsPage> {
  int _selectedGroup = 0;
  int _prevGroup = 0;

  static const List<({String title, String subtitle, IconData icon})>
      _groupDefs = <({String title, String subtitle, IconData icon})>[
    (
      title: '连接与抗审查',
      subtitle: '传输档位 · 回环豁免',
      icon: Icons.bolt_rounded,
    ),
    (
      title: '网络与防泄漏',
      subtitle: 'TUN · DNS · WFP 封口',
      icon: Icons.shield_outlined,
    ),
    (
      title: '自动化与场景',
      subtitle: '开机自启 · 游戏旁路',
      icon: Icons.auto_awesome_outlined,
    ),
    (
      title: '外观与动效',
      subtitle: '主题 · 强调色 · 动画',
      icon: Icons.palette_outlined,
    ),
    (
      title: 'MITM 与安全',
      subtitle: 'Root CA · 抓包策略',
      icon: Icons.security_rounded,
    ),
    (
      title: '同步与数据',
      subtitle: 'E2EE · 规则源 · 存储',
      icon: Icons.cloud_sync_outlined,
    ),
    (
      title: '桌面与关于',
      subtitle: '端口 · 快捷键 · 版本',
      icon: Icons.desktop_windows_outlined,
    ),
  ];

  void _openPortEditor(int currentPort) {
    final ctrl = TextEditingController(text: '$currentPort');
    KansoInsetSheet.show<void>(
      context,
      title: '修改本地混合代理端口',
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Text(
            'HTTP 代理将监听 127.0.0.1:<端口>，SOCKS5 代理自动监听 <端口 + 1>。修改后重连生效。',
            style: KansoTypography.bodySecondary(context.kanso.textSecondary)
                .copyWith(fontSize: 12.5, height: 1.5),
          ),
          const SizedBox(height: 12),
          TextField(
            controller: ctrl,
            autofocus: true,
            keyboardType: TextInputType.number,
            decoration: const InputDecoration(
              labelText: '混合代理端口 (1024 - 65534)',
              hintText: '7890',
            ),
          ),
          const SizedBox(height: 16),
          Row(
            children: <Widget>[
              KansoActionButton(
                label: '取消',
                onPressed: () => Navigator.of(context).pop(),
              ),
              const Spacer(),
              KansoActionButton(
                label: '保存端口',
                icon: Icons.check_rounded,
                primary: true,
                onPressed: () {
                  final parsed = int.tryParse(ctrl.text.trim());
                  if (parsed == null || parsed < 1024 || parsed > 65534) {
                    KansoToast.show(
                      context,
                      message: '请输入 1024 ~ 65534 之间的有效端口号',
                      tone: KansoStatusKind.warn,
                    );
                    return;
                  }
                  ref.read(kansoAppProvider.notifier).updateSettings(
                        (cur) => cur.copyWith(localMixedPort: parsed),
                      );
                  Navigator.of(context).pop();
                  KansoToast.show(
                    context,
                    message: '本地混合代理端口已更新为 $parsed（重连后生效）',
                    tone: KansoStatusKind.good,
                  );
                },
              ),
            ],
          ),
        ],
      ),
    ).whenComplete(() {
      WidgetsBinding.instance.addPostFrameCallback((_) => ctrl.dispose());
    });
  }

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final state = ref.watch(kansoAppProvider);
    final isWide = MediaQuery.sizeOf(context).width >= 820;
    final isConnected =
        state.connectionState == KansoConnectionVisualState.connected;

    final sections = _buildSections(context, state);

    if (!isWide) {
      return Column(
        children: <Widget>[
          Padding(
            padding: const EdgeInsets.fromLTRB(
              KansoSpacing.s16,
              KansoSpacing.s16,
              KansoSpacing.s16,
              KansoSpacing.s8,
            ),
            child: Row(
              children: <Widget>[
                Text('设置', style: KansoTypography.titlePage(t.textPrimary)),
                const Spacer(),
                KansoRuleChip(
                  label: isConnected ? 'Xo 运行中' : 'Xo 就绪',
                  tone: isConnected
                      ? KansoStatusKind.good
                      : KansoStatusKind.neutral,
                ),
              ],
            ),
          ),
          SizedBox(
            height: 40,
            child: ListView.separated(
              scrollDirection: Axis.horizontal,
              padding: const EdgeInsets.symmetric(horizontal: KansoSpacing.s16),
              itemCount: _groupDefs.length,
              separatorBuilder: (_, _) => const SizedBox(width: 8),
              itemBuilder: (_, i) {
                final def = _groupDefs[i];
                final active = _selectedGroup == i;
                return KansoSolidCard(
                  subtle: !active,
                  selected: active,
                  borderRadius: KansoRadii.pill,
                  padding: const EdgeInsets.symmetric(
                    horizontal: 12,
                    vertical: 8,
                  ),
                  onTap: () => setState(() {
                    _prevGroup = _selectedGroup;
                    _selectedGroup = i;
                  }),
                  child: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: <Widget>[
                      Icon(
                        def.icon,
                        size: 14,
                        color: active ? t.accent : t.textSecondary,
                      ),
                      const SizedBox(width: 6),
                      Text(
                        def.title,
                        style: KansoTypography.bodySecondary(
                          active ? t.accent : t.textSecondary,
                        ).copyWith(
                          fontSize: 12,
                          fontWeight:
                              active ? FontWeight.w600 : FontWeight.w500,
                        ),
                      ),
                    ],
                  ),
                );
              },
            ),
          ),
          const SizedBox(height: 8),
          Expanded(
            child: KansoTabTransition(
              childKey: ValueKey<int>(_selectedGroup),
              direction: _selectedGroup >= _prevGroup ? 1 : -1,
              motionTier: state.settings.motionTier,
              child: ListView(
                padding: const EdgeInsets.fromLTRB(
                  KansoSpacing.s16,
                  KansoSpacing.s8,
                  KansoSpacing.s16,
                  104,
                ),
                children: <Widget>[
                  KansoEntranceTransition(
                    index: 0,
                    motionTier: state.settings.motionTier,
                    child: sections[_selectedGroup],
                  ),
                ],
              ),
            ),
          ),
        ],
      );
    }

    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        SizedBox(
          width: 248,
          child: ListView(
            padding: const EdgeInsets.fromLTRB(
              KansoSpacing.s20,
              KansoSpacing.s20,
              KansoSpacing.s12,
              KansoSpacing.s20,
            ),
            children: <Widget>[
              Row(
                children: <Widget>[
                  Text('设置', style: KansoTypography.titlePage(t.textPrimary)),
                  const Spacer(),
                  Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 8,
                      vertical: 3,
                    ),
                    decoration: BoxDecoration(
                      color: isConnected
                          ? t.statusGood.withValues(alpha: 0.14)
                          : t.surfaceSubtle,
                      borderRadius: BorderRadius.circular(KansoRadii.pill),
                    ),
                    child: Row(
                      mainAxisSize: MainAxisSize.min,
                      children: <Widget>[
                        Container(
                          width: 6,
                          height: 6,
                          decoration: BoxDecoration(
                            color: isConnected ? t.statusGood : t.textTertiary,
                            shape: BoxShape.circle,
                          ),
                        ),
                        const SizedBox(width: 5),
                        Text(
                          isConnected ? 'gen ${state.activeGen}' : '就绪',
                          style: KansoTypography.codeMono(
                            isConnected ? t.statusGood : t.textTertiary,
                          ).copyWith(fontSize: 10.5),
                        ),
                      ],
                    ),
                  ),
                ],
              ),
              const SizedBox(height: KansoSpacing.s16),
              for (var i = 0; i < _groupDefs.length; i++)
                _SettingsNavTile(
                  icon: _groupDefs[i].icon,
                  title: _groupDefs[i].title,
                  subtitle: _groupDefs[i].subtitle,
                  selected: _selectedGroup == i,
                  onTap: () => setState(() {
                    _prevGroup = _selectedGroup;
                    _selectedGroup = i;
                  }),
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
              constraints: const BoxConstraints(maxWidth: 760),
              child: KansoTabTransition(
                childKey: ValueKey<int>(_selectedGroup),
                direction: _selectedGroup >= _prevGroup ? 1 : -1,
                motionTier: state.settings.motionTier,
                child: ListView(
                  padding: const EdgeInsets.fromLTRB(
                    KansoSpacing.s24,
                    KansoSpacing.s20,
                    KansoSpacing.s24,
                    KansoSpacing.s24,
                  ),
                  children: <Widget>[
                    KansoEntranceTransition(
                      index: 0,
                      motionTier: state.settings.motionTier,
                      child: sections[_selectedGroup],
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

  Widget _leadingIcon(BuildContext context, IconData icon, {Color? tint}) {
    final t = context.kanso;
    final c = tint ?? t.textSecondary;
    return Container(
      width: 32,
      height: 32,
      decoration: BoxDecoration(
        color: (tint ?? t.accent).withValues(alpha: tint != null ? 0.14 : 0.10),
        borderRadius: BorderRadius.circular(9),
      ),
      child: Icon(icon, size: 16, color: c),
    );
  }

  Widget _sectionHeader(
    BuildContext context, {
    required IconData icon,
    required String title,
    required String subtitle,
  }) {
    final t = context.kanso;
    return Padding(
      padding: const EdgeInsets.only(bottom: KansoSpacing.s16),
      child: Row(
        children: <Widget>[
          Container(
            width: 40,
            height: 40,
            decoration: BoxDecoration(
              color: t.accentSoft,
              borderRadius: BorderRadius.circular(12),
            ),
            child: Icon(icon, size: 20, color: t.accent),
          ),
          const SizedBox(width: 14),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  title,
                  style: KansoTypography.titleSection(t.textPrimary)
                      .copyWith(fontSize: 17, fontWeight: FontWeight.w700),
                ),
                const SizedBox(height: 2),
                Text(
                  subtitle,
                  style: KansoTypography.bodySecondary(t.textTertiary)
                      .copyWith(fontSize: 12),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  List<Widget> _buildSections(BuildContext context, KansoAppState state) {
    final t = context.kanso;
    final s = state.settings;
    final notifier = ref.read(kansoAppProvider.notifier);
    final storage = state.storageInfo;
    final syncSupported = state.isSupported('e2ee_sync');

    return <Widget>[
      // 0. 连接与抗审查
      Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          _sectionHeader(
            context,
            icon: Icons.bolt_rounded,
            title: '连接与抗审查',
            subtitle: '调整 Xo 纯 Rust 传输调度策略与本机回环保护',
          ),
          Padding(
            padding: const EdgeInsets.only(left: 4, bottom: 8),
            child: Row(
              children: <Widget>[
                Text(
                  '传输档位',
                  style: KansoTypography.labelOverline(t.textTertiary),
                ),
                const SizedBox(width: 8),
                const KansoRuleChip(label: '热重载', tone: KansoStatusKind.good),
              ],
            ),
          ),
          Row(
            children: <Widget>[
              Expanded(
                child: _PresetChoiceCard(
                  icon: Icons.tune_rounded,
                  title: '均衡',
                  subtitle: '低延迟与稳定性兼顾，适合日常主力使用',
                  selected: s.transportPreset == KansoTransportPreset.balanced,
                  onTap: () => notifier.updateSettings(
                    (cur) => cur.copyWith(
                      transportPreset: KansoTransportPreset.balanced,
                    ),
                  ),
                ),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: _PresetChoiceCard(
                  icon: Icons.rocket_launch_outlined,
                  title: '高速',
                  subtitle: '激进并发管线与大窗口，适合 4K 视频与大文件',
                  selected: s.transportPreset == KansoTransportPreset.fast,
                  onTap: () => notifier.updateSettings(
                    (cur) => cur.copyWith(
                      transportPreset: KansoTransportPreset.fast,
                    ),
                  ),
                ),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: _PresetChoiceCard(
                  icon: Icons.visibility_off_outlined,
                  title: '隐蔽',
                  subtitle: '强化流量填充与抗指纹特征，降低审查识别风险',
                  selected: s.transportPreset == KansoTransportPreset.stealth,
                  onTap: () => notifier.updateSettings(
                    (cur) => cur.copyWith(
                      transportPreset: KansoTransportPreset.stealth,
                    ),
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: KansoSpacing.s16),
          KansoSettingsGroup(
            title: '连接边界',
            children: <Widget>[
              KansoSettingsRow(
                leading: _leadingIcon(context, Icons.loop_rounded),
                title: '回环地址豁免',
                subtitle: '避免本机 127.0.0.1 / localhost 调试流量误入代理隧道',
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
        ],
      ),

      // 1. 网络与防泄漏
      Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          _sectionHeader(
            context,
            icon: Icons.shield_outlined,
            title: '网络与防泄漏',
            subtitle: '控制虚拟网卡接管、DNS 缓存策略与系统级泄漏防护',
          ),
          KansoSettingsGroup(
            title: '虚拟网卡与路由',
            children: <Widget>[
              KansoSettingsRow(
                leading: _leadingIcon(context, Icons.lan_outlined, tint: t.accent),
                title: 'TUN 接管模式',
                subtitle: 'Windows 经 XoHelperService 提权拉起 Wintun 虚拟网卡',
                effect: KansoSettingEffect.reconnect,
                trailing: KansoToggleSwitch(
                  value: s.useTunMode,
                  onChanged: (v) => notifier.updateSettings(
                    (cur) => cur.copyWith(useTunMode: v),
                  ),
                ),
              ),
              KansoSettingsRow(
                leading: _leadingIcon(context, Icons.cleaning_services_outlined),
                title: '退出自动清理路由与 DNS',
                subtitle: '关闭应用时还原系统代理与路由表，避免断网残留',
                trailing: KansoToggleSwitch(
                  value: s.cleanupOnExit,
                  onChanged: (v) => notifier.updateSettings(
                    (cur) => cur.copyWith(cleanupOnExit: v),
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: KansoSpacing.s16),
          KansoSettingsGroup(
            title: 'DNS 与防泄漏护盾',
            children: <Widget>[
              KansoSettingsRow(
                leading: _leadingIcon(
                  context,
                  Icons.dns_outlined,
                  tint: t.statusGood,
                ),
                title: 'DNS 乐观缓存 (serveStale)',
                subtitle: '先返回缓存解析再后台异步续期，显著降低首包等待',
                effect: KansoSettingEffect.hotReload,
                trailing: KansoToggleSwitch(
                  value: s.serveStale,
                  onChanged: (v) => notifier.updateSettings(
                    (cur) => cur.copyWith(serveStale: v),
                  ),
                ),
              ),
              KansoSettingsRow(
                leading: _leadingIcon(context, Icons.gpp_good_outlined),
                title: '禁用 SMHNR',
                subtitle: '减少 Windows 多宿主智能名称解析导致的并行 DNS 泄漏',
                effect: KansoSettingEffect.reconnect,
                trailing: KansoToggleSwitch(
                  value: s.disableSmhnr,
                  onChanged: (v) => notifier.updateSettings(
                    (cur) => cur.copyWith(disableSmhnr: v),
                  ),
                ),
              ),
              KansoSettingsRow(
                leading: _leadingIcon(
                  context,
                  Icons.lock_outline_rounded,
                  tint: t.statusWarn,
                ),
                title: 'WFP 硬封口 (Kill Switch)',
                subtitle: '隧道异常中断时经 Windows Filtering Platform 阻断明文直连',
                effect: KansoSettingEffect.reconnect,
                trailing: KansoToggleSwitch(
                  value: s.wfpKillSwitch,
                  onChanged: (v) => notifier.updateSettings(
                    (cur) => cur.copyWith(wfpKillSwitch: v),
                  ),
                ),
              ),
              KansoSettingsRow(
                leading: _leadingIcon(
                  context,
                  Icons.verified_user_outlined,
                  tint: t.statusGood,
                ),
                title: '全局强制校验证书',
                subtitle: '忽略订阅中的 insecure / allowInsecure 字段，防止中间人劫持',
                effect: KansoSettingEffect.reconnect,
                trailing: KansoToggleSwitch(
                  value: s.enforceTlsCertVerify,
                  onChanged: (v) => notifier.updateSettings(
                    (cur) => cur.copyWith(enforceTlsCertVerify: v),
                  ),
                ),
              ),
              KansoSettingsRow(
                leading: _leadingIcon(
                  context,
                  Icons.shield_outlined,
                  tint: t.accent,
                ),
                title: 'iOS 严格全局隧道 (includeAllNetworks)',
                subtitle: '强制接管全部苹果系统流量（开启后可能影响 AirPlay 与推送通知）',
                effect: KansoSettingEffect.reconnect,
                trailing: KansoToggleSwitch(
                  value: s.iosStrictAllNetworks,
                  onChanged: (v) => notifier.updateSettings(
                    (cur) => cur.copyWith(iosStrictAllNetworks: v),
                  ),
                ),
              ),
            ],
          ),
        ],
      ),

      // 2. 自动化与场景
      Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          _sectionHeader(
            context,
            icon: Icons.auto_awesome_outlined,
            title: '自动化与场景',
            subtitle: '开机静默启动与本机专属游戏旁路规则',
          ),
          KansoSettingsGroup(
            title: '启动与自动化',
            children: <Widget>[
              KansoSettingsRow(
                leading: _leadingIcon(context, Icons.power_settings_new_rounded),
                title: '开机静默自启 (--minimized)',
                subtitle: 'Windows 经 launch_at_startup 写入开机启动项并最小化至托盘',
                trailing: KansoToggleSwitch(
                  value: s.launchMinimized,
                  onChanged: (v) => notifier.updateSettings(
                    (cur) => cur.copyWith(launchMinimized: v),
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: KansoSpacing.s16),
          KansoSettingsGroup(
            title: '设备本地策略（不参与跨设备同步）',
            children: <Widget>[
              KansoSettingsRow(
                leading: _leadingIcon(context, Icons.sports_esports_outlined),
                title: 'Windows 游戏静默旁路名单',
                subtitle: s.gameBypassList.isEmpty
                    ? '当前未配置旁路进程，游戏直连名单仅保存在本机'
                    : s.gameBypassList.join(', '),
                trailing: KansoRuleChip(
                  label: '${s.gameBypassList.length} 项',
                ),
              ),
            ],
          ),
        ],
      ),

      // 3. 外观与动效
      Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          _sectionHeader(
            context,
            icon: Icons.palette_outlined,
            title: '外观与动效',
            subtitle: '定制深浅色主题、品牌强调色与动画反馈细腻度',
          ),
          Padding(
            padding: const EdgeInsets.only(left: 4, bottom: 8),
            child: Text(
              '主题模式',
              style: KansoTypography.labelOverline(t.textTertiary),
            ),
          ),
          Row(
            children: <Widget>[
              Expanded(
                child: _ThemePreviewCard(
                  label: '跟随系统',
                  mode: ThemeMode.system,
                  selected: s.themeMode == ThemeMode.system,
                  accentPreset: s.accentPreset,
                  onTap: () => notifier.updateSettings(
                    (cur) => cur.copyWith(themeMode: ThemeMode.system),
                  ),
                ),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: _ThemePreviewCard(
                  label: '宣纸浅色',
                  mode: ThemeMode.light,
                  selected: s.themeMode == ThemeMode.light,
                  accentPreset: s.accentPreset,
                  onTap: () => notifier.updateSettings(
                    (cur) => cur.copyWith(themeMode: ThemeMode.light),
                  ),
                ),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: _ThemePreviewCard(
                  label: '墨玉深空',
                  mode: ThemeMode.dark,
                  selected: s.themeMode == ThemeMode.dark,
                  accentPreset: s.accentPreset,
                  onTap: () => notifier.updateSettings(
                    (cur) => cur.copyWith(themeMode: ThemeMode.dark),
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: KansoSpacing.s16),
          Padding(
            padding: const EdgeInsets.only(left: 4, bottom: 8),
            child: Text(
              '强调色预设',
              style: KansoTypography.labelOverline(t.textTertiary),
            ),
          ),
          Row(
            children: <Widget>[
              Expanded(
                child: _AccentSwatchCard(
                  label: '星海蓝',
                  subtitle: 'Sapphire',
                  swatch: t.isDark
                      ? KansoColors.darkAccentCobalt
                      : KansoColors.lightAccentCobalt,
                  selected: s.accentPreset == KansoAccentPreset.cobalt,
                  onTap: () => notifier.updateSettings(
                    (cur) => cur.copyWith(accentPreset: KansoAccentPreset.cobalt),
                  ),
                ),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: _AccentSwatchCard(
                  label: '月光银',
                  subtitle: 'Titanium',
                  swatch: t.isDark
                      ? KansoColors.darkAccentGraphite
                      : KansoColors.lightAccentGraphite,
                  selected: s.accentPreset == KansoAccentPreset.graphite,
                  onTap: () => notifier.updateSettings(
                    (cur) =>
                        cur.copyWith(accentPreset: KansoAccentPreset.graphite),
                  ),
                ),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: _AccentSwatchCard(
                  label: '青瓷玉',
                  subtitle: 'Celadon',
                  swatch: t.isDark
                      ? KansoColors.darkAccentSlateTeal
                      : KansoColors.lightAccentSlateTeal,
                  selected: s.accentPreset == KansoAccentPreset.slateTeal,
                  onTap: () => notifier.updateSettings(
                    (cur) =>
                        cur.copyWith(accentPreset: KansoAccentPreset.slateTeal),
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: KansoSpacing.s16),
          KansoSettingsGroup(
            title: '动效与交互反馈',
            children: <Widget>[
              KansoSettingsRow(
                leading: _leadingIcon(context, Icons.animation_rounded),
                title: '动效档位',
                subtitle: '调节页面切换与弹窗弹簧动画强度',
                trailing: SizedBox(
                  width: 196,
                  child: KansoSegmentedPill<KansoMotionTier>(
                    height: 30,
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
                leading: _leadingIcon(context, Icons.vibration_rounded),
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
        ],
      ),

      // 4. MITM 与安全
      Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          _sectionHeader(
            context,
            icon: Icons.security_rounded,
            title: 'MITM 与安全',
            subtitle: '管理本地签名根证书、抓包超时熔断与 Pinning 绕过',
          ),
          KansoSettingsGroup(
            title: '证书与抓包防护',
            children: <Widget>[
              KansoSettingsRow(
                leading: _leadingIcon(
                  context,
                  Icons.verified_user_outlined,
                  tint: state.isSupported('mitm') ? t.statusGood : t.statusWarn,
                ),
                title: 'Xo Root CA 管理',
                subtitle: '点击打开本地根证书安装与指纹校验向导',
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
                leading: _leadingIcon(context, Icons.timer_outlined),
                title: '完整抓包自动关闭',
                subtitle: '防止忘记关闭 MITM 抓包导致内存或磁盘增长',
                trailing: KansoRuleChip(label: '${s.captureAutoOffMinutes} 分钟'),
              ),
              KansoSettingsRow(
                leading: _leadingIcon(context, Icons.phonelink_lock_outlined),
                title: 'Pinning 应用默认绕过',
                subtitle: '对强制证书锁定的银行/金融应用自动直通 TLS',
                trailing: KansoToggleSwitch(
                  value: s.pinningBypassEnabled,
                  onChanged: (v) => notifier.updateSettings(
                    (cur) => cur.copyWith(pinningBypassEnabled: v),
                  ),
                ),
              ),
            ],
          ),
        ],
      ),

      // 5. 同步与数据
      Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          _sectionHeader(
            context,
            icon: Icons.cloud_sync_outlined,
            title: '同步与数据',
            subtitle: '查看 DPAPI 加密本地状态、规则源与历史统计数据',
          ),
          Row(
            children: <Widget>[
              Expanded(
                child: KansoSolidCard(
                  padding: const EdgeInsets.all(KansoSpacing.s16),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        '本地加密状态文件',
                        style: KansoTypography.bodySecondary(t.textTertiary)
                            .copyWith(fontSize: 11.5),
                      ),
                      const SizedBox(height: 6),
                      Text(
                        state.localStoreBytes == null
                            ? '尚未落盘'
                            : formatKansoBytes(state.localStoreBytes!),
                        style: KansoTypography.titleSection(t.textPrimary)
                            .copyWith(fontSize: 18, fontWeight: FontWeight.w700),
                      ),
                      const SizedBox(height: 4),
                      Text(
                        '请求 ${state.timelineEvents.length} · DNS ${state.dnsQueries.length} · 时段 ${state.hourlyBuckets.length}',
                        style: KansoTypography.codeMono(t.textSecondary)
                            .copyWith(fontSize: 11),
                      ),
                    ],
                  ),
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: KansoSolidCard(
                  padding: const EdgeInsets.all(KansoSpacing.s16),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        'SQLite 内核数据库',
                        style: KansoTypography.bodySecondary(t.textTertiary)
                            .copyWith(fontSize: 11.5),
                      ),
                      const SizedBox(height: 6),
                      Text(
                        storage == null
                            ? '— / —'
                            : '${formatKansoBytes(storage.metaDbBytes)} / ${formatKansoBytes(storage.statsDbBytes)}',
                        style: KansoTypography.titleSection(t.textPrimary)
                            .copyWith(fontSize: 18, fontWeight: FontWeight.w700),
                      ),
                      const SizedBox(height: 4),
                      Text(
                        'xo-meta.db · xo-stats.db',
                        style: KansoTypography.codeMono(t.textSecondary)
                            .copyWith(fontSize: 11),
                      ),
                    ],
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: KansoSpacing.s16),
          KansoSettingsGroup(
            title: '同步与规则源',
            children: <Widget>[
              KansoSettingsRow(
                leading: _leadingIcon(context, Icons.sync_lock_outlined),
                title: '自托管 E2EE 同步',
                subtitle: syncSupported
                    ? '端到端加密同步订阅与覆写规则（不同步设备本地策略）'
                    : '未配置 / 待 ${state.phaseHintOf('e2ee_sync')} 接入',
                trailing: KansoRuleChip(
                  label: syncSupported
                      ? '可用'
                      : '待接入 · ${state.phaseHintOf('e2ee_sync')}',
                  tone: syncSupported
                      ? KansoStatusKind.good
                      : KansoStatusKind.warn,
                ),
              ),
              KansoSettingsRow(
                leading: _leadingIcon(context, Icons.public_rounded),
                title: '活跃规则源',
                subtitle: s.ruleSourceMirror,
                effect: KansoSettingEffect.hotReload,
              ),
              KansoSettingsRow(
                leading: _leadingIcon(context, Icons.donut_large_rounded),
                title: '总览流量分布图模式',
                subtitle: switch (s.trafficChartMode) {
                  KansoTrafficChartMode.upDown => '按上传 / 下载双通道分段展示',
                  KansoTrafficChartMode.proxyDirect => '按代理 / 直连分流占比展示',
                  KansoTrafficChartMode.fourWay => '四段全维展示（代理下载/上传 · 直连下载/上传）',
                },
                trailing: SizedBox(
                  width: 240,
                  child: KansoSegmentedPill<KansoTrafficChartMode>(
                    height: 30,
                    items: const <KansoSegmentItem<KansoTrafficChartMode>>[
                      KansoSegmentItem(
                        value: KansoTrafficChartMode.upDown,
                        label: '上传/下载',
                      ),
                      KansoSegmentItem(
                        value: KansoTrafficChartMode.proxyDirect,
                        label: '代理/直连',
                      ),
                      KansoSegmentItem(
                        value: KansoTrafficChartMode.fourWay,
                        label: '全维4段',
                      ),
                    ],
                    selected: s.trafficChartMode,
                    onChanged: (v) => notifier.updateSettings(
                      (cur) => cur.copyWith(trafficChartMode: v),
                    ),
                  ),
                ),
              ),
              KansoSettingsRow(
                leading: _leadingIcon(context, Icons.history_rounded),
                title: '最近请求保留上限',
                subtitle: s.maxHistoryEvents == 0
                    ? '无限保留（按设备内存动态承载，桌面端推荐 1000 或 5000）'
                    : '最多保留最近 ${s.maxHistoryEvents} 条连接请求记录',
                trailing: SizedBox(
                  width: 210,
                  child: KansoSegmentedPill<int>(
                    height: 30,
                    items: const <KansoSegmentItem<int>>[
                      KansoSegmentItem(value: 1000, label: '1000'),
                      KansoSegmentItem(value: 5000, label: '5000'),
                      KansoSegmentItem(value: 0, label: '无限'),
                    ],
                    selected: s.maxHistoryEvents,
                    onChanged: (v) => notifier.updateSettings(
                      (cur) => cur.copyWith(maxHistoryEvents: v),
                    ),
                  ),
                ),
              ),
              KansoSettingsRow(
                leading: _leadingIcon(
                  context,
                  Icons.playlist_remove_rounded,
                  tint: t.statusWarn,
                ),
                title: '仅清空最近请求',
                subtitle: '只删除当前 ${state.timelineEvents.length} 条请求记录，保留累计流量、峰值速率与分时段统计',
                trailing: KansoActionButton(
                  label: '仅清请求',
                  onPressed: state.timelineEvents.isEmpty
                      ? null
                      : () async {
                          final ok = await KansoConfirmDialog.show(
                            context,
                            title: '仅清空最近请求记录？',
                            message:
                                '仅清空 ${state.timelineEvents.length} 条最近请求明细，累计流量、峰值速率、分时段柱图、节点与设置都会完整保留。',
                            confirmLabel: '确认清空',
                            cancelLabel: '取消',
                          );
                          if (!ok || !context.mounted) return;
                          notifier.clearRecentRequestsOnly();
                          KansoToast.show(
                            context,
                            message: '已清空最近请求记录（累计流量已保留）',
                            tone: KansoStatusKind.good,
                          );
                        },
                ),
              ),
              KansoSettingsRow(
                leading: _leadingIcon(
                  context,
                  Icons.delete_sweep_outlined,
                  tint: t.statusError,
                ),
                title: '清空历史流量与请求记录',
                subtitle: '仅清理累计流量、峰值速率、请求/DNS 历史，保留所有节点与设置',
                trailing: KansoActionButton(
                  label: '清空历史',
                  onPressed: () async {
                    final ok = await KansoConfirmDialog.show(
                      context,
                      title: '清空历史流量与请求记录？',
                      message:
                          '将清空累计流量、峰值速率、最近请求、DNS 查询记录和分时段柱图，不会影响已保存的节点与设置。',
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
                ),
              ),
            ],
          ),
        ],
      ),

      // 6. 桌面与关于
      Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          _sectionHeader(
            context,
            icon: Icons.desktop_windows_outlined,
            title: '桌面与关于',
            subtitle: '配置本地混合代理端口、全局快捷键、托盘行为与内核版本信息',
          ),
          KansoSettingsGroup(
            title: '代理端口与桌面集成',
            children: <Widget>[
              KansoSettingsRow(
                leading: _leadingIcon(context, Icons.settings_ethernet_rounded),
                title: '本地混合代理端口',
                subtitle:
                    'HTTP 127.0.0.1:${s.localMixedPort} · SOCKS5 127.0.0.1:${s.localMixedPort + 1}',
                effect: KansoSettingEffect.reconnect,
                trailing: KansoRuleChip(label: ':${s.localMixedPort}'),
                onTap: () => _openPortEditor(s.localMixedPort),
              ),
              KansoSettingsRow(
                leading: _leadingIcon(context, Icons.wifi_tethering_rounded),
                title: '允许局域网连接',
                subtitle: '开启后同一局域网下的手机/主机可通过本机内网 IP 接入代理',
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
                leading: _leadingIcon(context, Icons.minimize_rounded),
                title: '关闭窗口时最小化至托盘',
                subtitle: '点击右上角关闭按钮后保持后台代理运行',
                trailing: KansoToggleSwitch(
                  value: s.minimizeToTrayOnClose,
                  onChanged: (v) => notifier.updateSettings(
                    (cur) => cur.copyWith(minimizeToTrayOnClose: v),
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: KansoSpacing.s16),
          KansoSolidCard(
            padding: const EdgeInsets.all(KansoSpacing.s20),
            child: Row(
              children: <Widget>[
                Image.asset(
                  'assets/icons/kanso_logo_dark.png',
                  width: 52,
                  height: 52,
                  filterQuality: FilterQuality.high,
                ),
                const SizedBox(width: 16),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Row(
                        children: <Widget>[
                          Text(
                            'Kanso · 简素',
                            style: KansoTypography.titleSection(t.textPrimary)
                                .copyWith(
                              fontSize: 16,
                              fontWeight: FontWeight.w700,
                            ),
                          ),
                          const SizedBox(width: 8),
                          const KansoRuleChip(
                            label: 'AGPL-3.0-only',
                            tone: KansoStatusKind.good,
                          ),
                        ],
                      ),
                      const SizedBox(height: 4),
                      Text(
                        'powered by Xo 纯 Rust 代理内核 · 零 Go 运行时 · aws-lc-rs 全栈密码库',
                        style: KansoTypography.bodySecondary(t.textSecondary)
                            .copyWith(fontSize: 12),
                      ),
                      const SizedBox(height: 6),
                      Text(
                        'compile_gen ${state.activeGen} · 已加载 ${state.ruleCount} 条路由规则',
                        style: KansoTypography.codeMono(t.textTertiary)
                            .copyWith(fontSize: 11),
                      ),
                    ],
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

class _PresetChoiceCard extends StatelessWidget {
  const _PresetChoiceCard({
    required this.icon,
    required this.title,
    required this.subtitle,
    required this.selected,
    required this.onTap,
  });

  final IconData icon;
  final String title;
  final String subtitle;
  final bool selected;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    return KansoSolidCard(
      selected: selected,
      padding: const EdgeInsets.all(14),
      onTap: onTap,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            children: <Widget>[
              Container(
                width: 30,
                height: 30,
                decoration: BoxDecoration(
                  color: selected ? t.accent : t.surfaceSubtle,
                  borderRadius: BorderRadius.circular(9),
                ),
                child: Icon(
                  icon,
                  size: 16,
                  color: selected ? t.onAccent : t.textSecondary,
                ),
              ),
              const Spacer(),
              if (selected)
                Icon(Icons.check_circle_rounded, size: 16, color: t.accent),
            ],
          ),
          const SizedBox(height: 10),
          Text(
            title,
            style: KansoTypography.bodyPrimary(t.textPrimary).copyWith(
              fontSize: 13.5,
              fontWeight: FontWeight.w600,
            ),
          ),
          const SizedBox(height: 4),
          Text(
            subtitle,
            maxLines: 2,
            overflow: TextOverflow.ellipsis,
            style: KansoTypography.bodySecondary(t.textTertiary)
                .copyWith(fontSize: 11.5, height: 1.4),
          ),
        ],
      ),
    );
  }
}

class _ThemePreviewCard extends StatelessWidget {
  const _ThemePreviewCard({
    required this.label,
    required this.mode,
    required this.selected,
    required this.accentPreset,
    required this.onTap,
  });

  final String label;
  final ThemeMode mode;
  final bool selected;
  final KansoAccentPreset accentPreset;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final lightTok = KansoThemeTokens.light(accentPreset: accentPreset);
    final darkTok = KansoThemeTokens.dark(accentPreset: accentPreset);

    Widget buildMiniWindow(KansoThemeTokens tok) {
      return Container(
        color: tok.canvas,
        padding: const EdgeInsets.all(7),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Row(
              children: <Widget>[
                Container(
                  width: 14,
                  height: 5,
                  decoration: BoxDecoration(
                    color: tok.accent,
                    borderRadius: BorderRadius.circular(3),
                  ),
                ),
                const SizedBox(width: 4),
                Container(
                  width: 20,
                  height: 5,
                  decoration: BoxDecoration(
                    color: tok.surfaceSubtle,
                    borderRadius: BorderRadius.circular(3),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 6),
            Expanded(
              child: Container(
                decoration: BoxDecoration(
                  color: tok.surface,
                  borderRadius: BorderRadius.circular(5),
                  border: Border.all(color: tok.borderHairline, width: 0.8),
                ),
              ),
            ),
          ],
        ),
      );
    }

    return KansoSolidCard(
      selected: selected,
      padding: const EdgeInsets.all(10),
      onTap: onTap,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          ClipRRect(
            borderRadius: BorderRadius.circular(8),
            child: SizedBox(
              height: 54,
              child: mode == ThemeMode.system
                  ? Row(
                      children: <Widget>[
                        Expanded(child: buildMiniWindow(lightTok)),
                        Expanded(child: buildMiniWindow(darkTok)),
                      ],
                    )
                  : buildMiniWindow(
                      mode == ThemeMode.light ? lightTok : darkTok,
                    ),
            ),
          ),
          const SizedBox(height: 8),
          Row(
            children: <Widget>[
              Text(
                label,
                style: KansoTypography.bodyPrimary(
                  selected ? t.accent : t.textPrimary,
                ).copyWith(fontSize: 12.5, fontWeight: FontWeight.w600),
              ),
              const Spacer(),
              if (selected)
                Icon(Icons.check_circle_rounded, size: 15, color: t.accent),
            ],
          ),
        ],
      ),
    );
  }
}

class _AccentSwatchCard extends StatelessWidget {
  const _AccentSwatchCard({
    required this.label,
    required this.subtitle,
    required this.swatch,
    required this.selected,
    required this.onTap,
  });

  final String label;
  final String subtitle;
  final Color swatch;
  final bool selected;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    return KansoSolidCard(
      selected: selected,
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 11),
      onTap: onTap,
      child: Row(
        children: <Widget>[
          Container(
            width: 22,
            height: 22,
            decoration: BoxDecoration(
              color: swatch,
              shape: BoxShape.circle,
              border: Border.all(
                color: selected ? t.textPrimary : t.borderHairline,
                width: selected ? 1.8 : 1,
              ),
            ),
          ),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  label,
                  style: KansoTypography.bodyPrimary(t.textPrimary).copyWith(
                    fontSize: 12.5,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                Text(
                  subtitle,
                  style: KansoTypography.codeMono(t.textTertiary)
                      .copyWith(fontSize: 10),
                ),
              ],
            ),
          ),
          if (selected)
            Icon(Icons.check_rounded, size: 15, color: t.accent),
        ],
      ),
    );
  }
}

class _SettingsNavTile extends StatefulWidget {
  const _SettingsNavTile({
    required this.icon,
    required this.title,
    required this.subtitle,
    required this.selected,
    required this.onTap,
  });

  final IconData icon;
  final String title;
  final String subtitle;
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
      padding: const EdgeInsets.only(bottom: 4),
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
            scale: (_down && !disableAnim) ? 0.97 : 1.0,
            duration: disableAnim
                ? Duration.zero
                : (_down
                    ? KansoMotion.durationPress
                    : const Duration(milliseconds: 180)),
            curve: _down ? KansoMotion.curveEaseOut : Curves.easeOutBack,
            child: AnimatedContainer(
              duration: disableAnim ? Duration.zero : KansoMotion.durationFast,
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 9),
              decoration: ShapeDecoration(
                color: widget.selected
                    ? t.accentSoft
                    : (_hovered
                        ? t.surfaceSubtle.withValues(alpha: 0.65)
                        : KansoColors.transparent),
                shape: KansoShapes.squircle(
                  12,
                  side: widget.selected
                      ? BorderSide(
                          color: t.accent.withValues(alpha: 0.35),
                          width: KansoRadii.hairlineWidth(context),
                        )
                      : BorderSide.none,
                ),
              ),
              child: Row(
                children: <Widget>[
                  AnimatedContainer(
                    duration: disableAnim
                        ? Duration.zero
                        : const Duration(milliseconds: 220),
                    curve: Curves.easeOutBack,
                    width: 3.0,
                    height: (widget.selected || _hovered) ? 18.0 : 0.0,
                    margin: const EdgeInsets.only(right: 8),
                    decoration: BoxDecoration(
                      color: t.accent,
                      borderRadius: BorderRadius.circular(KansoRadii.pill),
                      boxShadow: (widget.selected || _hovered)
                          ? <BoxShadow>[
                              BoxShadow(
                                color: t.accent.withValues(alpha: 0.55),
                                blurRadius: 6,
                              ),
                            ]
                          : null,
                    ),
                  ),
                  AnimatedContainer(
                    duration: disableAnim
                        ? Duration.zero
                        : KansoMotion.durationFast,
                    width: 30,
                    height: 30,
                    decoration: BoxDecoration(
                      color: widget.selected ? t.accent : t.surfaceSubtle,
                      borderRadius: BorderRadius.circular(9),
                    ),
                    child: Icon(
                      widget.icon,
                      size: 15,
                      color: widget.selected ? t.onAccent : t.textSecondary,
                    ),
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: <Widget>[
                        Text(
                          widget.title,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: KansoTypography.bodyPrimary(
                            widget.selected ? t.accent : t.textPrimary,
                          ).copyWith(
                            fontSize: 12.5,
                            fontWeight: widget.selected
                                ? FontWeight.w600
                                : FontWeight.w500,
                          ),
                        ),
                        const SizedBox(height: 1),
                        Text(
                          widget.subtitle,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: KansoTypography.bodySecondary(t.textTertiary)
                              .copyWith(fontSize: 10.5),
                        ),
                      ],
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
