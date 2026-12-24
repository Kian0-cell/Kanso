import 'dart:async';
import 'dart:io' show Platform;

import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';
import 'package:window_manager/window_manager.dart';

import '../design/kanso_design.dart';
import '../features/extensions/kanso_extensions_page.dart';
import '../features/insights/kanso_insights_page.dart';
import '../features/nodes/kanso_nodes_page.dart';
import '../features/overview/kanso_overview_page.dart';
import '../features/settings/kanso_settings_page.dart';
import '../state/kanso_models.dart';
import '../state/kanso_providers.dart';
import 'kanso_updater.dart';
import 'kanso_window_bounds.dart';

/// Adaptive 4+1 navigation shell (ARCHITECTURE.md §10.2).
///
/// - Mobile/narrow: centered floating `KansoGlassBar` (`>24px` scroll down hides
///   labels, `>12px` scroll up expands).
/// - Desktop/wide (`>= 760px`): frameless top chrome + `200px`/`64px` collapsible
///   sidebar + pinned bottom `设置`.
/// - Freezes background tab animations via [TickerMode].
/// - Handles desktop shortcuts `Ctrl+1..4`, `Ctrl+,`, `Ctrl+K`, `Ctrl+R`, `Esc`.
class KansoShell extends ConsumerStatefulWidget {
  const KansoShell({
    super.key,
    this.reduceTransparency = false,
    this.onRequestTrayMode,
  });

  final bool reduceTransparency;
  final VoidCallback? onRequestTrayMode;

  @override
  ConsumerState<KansoShell> createState() => _KansoShellState();
}

class _KansoShellState extends ConsumerState<KansoShell> {
  int _selectedIndex = 0;
  int _insightsInitialTab = 0;
  bool _barMinimized = false;
  double _accumScrollDelta = 0;

  static const List<KansoBarDestination> _primaryDestinations =
      <KansoBarDestination>[
    KansoBarDestination(
      icon: Icons.dashboard_outlined,
      selectedIcon: Icons.dashboard_rounded,
      label: '总览',
    ),
    KansoBarDestination(
      icon: Icons.dns_outlined,
      selectedIcon: Icons.dns_rounded,
      label: '节点',
    ),
    KansoBarDestination(
      icon: Icons.insights_outlined,
      selectedIcon: Icons.insights_rounded,
      label: '洞察',
    ),
    KansoBarDestination(
      icon: Icons.extension_outlined,
      selectedIcon: Icons.extension_rounded,
      label: '扩展',
    ),
  ];

  bool _onScroll(ScrollNotification notification) {
    if (notification is ScrollUpdateNotification) {
      final delta = notification.scrollDelta ?? 0;
      if ((delta > 0 && _accumScrollDelta < 0) ||
          (delta < 0 && _accumScrollDelta > 0)) {
        _accumScrollDelta = 0;
      }
      _accumScrollDelta += delta;
      if (_accumScrollDelta > 24 && !_barMinimized) {
        setState(() => _barMinimized = true);
        _accumScrollDelta = 0;
      } else if (_accumScrollDelta < -12 && _barMinimized) {
        setState(() => _barMinimized = false);
        _accumScrollDelta = 0;
      }
    }
    return false;
  }

  void _selectIndex(int idx) {
    if (idx != _selectedIndex) {
      KansoHaptics.selection();
      setState(() {
        _selectedIndex = idx;
        _barMinimized = false;
      });
    }
  }

  void _openQuickCommandPalette() {
    KansoInsetSheet.show<void>(
      context,
      title: '快速指令',
      child: _CommandPaletteSheet(
        onNavigate: (idx, {int? insightsTab}) {
          Navigator.of(context).pop();
          if (insightsTab != null) {
            setState(() {
              _insightsInitialTab = insightsTab;
              _selectedIndex = 2;
            });
          } else {
            _selectIndex(idx);
          }
        },
        onHotReload: () async {
          Navigator.of(context).pop();
          final err = await ref.read(kansoAppProvider.notifier).triggerHotReload();
          if (!mounted) return;
          final st = ref.read(kansoAppProvider);
          KansoToast.show(
            context,
            message: err ??
                (st.connectionState == KansoConnectionVisualState.connected
                    ? '已完成无感热重载（gen ${st.activeGen} · ${st.ruleCount} 条规则）'
                    : '核心未启动，启动后将应用最新规则'),
            tone: err != null ? KansoStatusKind.error : KansoStatusKind.good,
          );
        },
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final state = ref.watch(kansoAppProvider);
    final notifier = ref.read(kansoAppProvider.notifier);
    final isWide = MediaQuery.sizeOf(context).width >= 760 ||
        (!kIsWeb && Platform.isWindows && MediaQuery.sizeOf(context).width >= 680);

    final pages = <Widget>[
      KansoOverviewPage(
        onOpenTrafficRanking: () => setState(() {
          _insightsInitialTab = 1;
          _selectedIndex = 2;
        }),
        onOpenTimeline: () => setState(() {
          _insightsInitialTab = 0;
          _selectedIndex = 2;
        }),
        onOpenNodes: () => _selectIndex(1),
      ),
      const KansoNodesPage(),
      KansoInsightsPage(
        key: ValueKey<int>(_insightsInitialTab),
        initialTab: _insightsInitialTab,
      ),
      const KansoExtensionsPage(),
      const KansoSettingsPage(),
    ];

    final contentStack = IndexedStack(
      index: _selectedIndex,
      children: <Widget>[
        for (var i = 0; i < pages.length; i++)
          TickerMode(
            enabled: i == _selectedIndex,
            child: AnimatedOpacity(
              opacity: i == _selectedIndex ? 1.0 : 0.0,
              duration: KansoMotion.effectiveDuration(
                context,
                KansoMotion.durationTab,
                tier: state.settings.motionTier,
              ),
              curve: KansoMotion.curveEaseOut,
              child: AnimatedSlide(
                offset: i == _selectedIndex
                    ? Offset.zero
                    : const Offset(0, 0.015),
                duration: KansoMotion.effectiveDuration(
                  context,
                  KansoMotion.durationTab,
                  tier: state.settings.motionTier,
                ),
                curve: KansoMotion.curveEaseOut,
                child: pages[i],
              ),
            ),
          ),
      ],
    );

    final shortcuts = <ShortcutActivator, Intent>{
      const SingleActivator(LogicalKeyboardKey.digit1, control: true):
          const _NavIntent(0),
      const SingleActivator(LogicalKeyboardKey.digit2, control: true):
          const _NavIntent(1),
      const SingleActivator(LogicalKeyboardKey.digit3, control: true):
          const _NavIntent(2),
      const SingleActivator(LogicalKeyboardKey.digit4, control: true):
          const _NavIntent(3),
      const SingleActivator(LogicalKeyboardKey.comma, control: true):
          const _NavIntent(4),
      const SingleActivator(LogicalKeyboardKey.keyK, control: true):
          const _PaletteIntent(),
      const SingleActivator(LogicalKeyboardKey.keyR, control: true):
          const _ReloadIntent(),
    };

    return Shortcuts(
      shortcuts: shortcuts,
      child: Actions(
        actions: <Type, Action<Intent>>{
          _NavIntent: CallbackAction<_NavIntent>(
            onInvoke: (i) {
              _selectIndex(i.index);
              return null;
            },
          ),
          _PaletteIntent: CallbackAction<_PaletteIntent>(
            onInvoke: (_) {
              _openQuickCommandPalette();
              return null;
            },
          ),
          _ReloadIntent: CallbackAction<_ReloadIntent>(
            onInvoke: (_) {
              unawaited(() async {
                final err = await notifier.triggerHotReload();
                if (!context.mounted) return;
                final latest = ref.read(kansoAppProvider);
                KansoToast.show(
                  context,
                  message: err ??
                      (latest.connectionState ==
                              KansoConnectionVisualState.connected
                          ? '已热重载快照（gen ${latest.activeGen} · ${latest.ruleCount} 条规则）'
                          : '核心未启动，暂无活跃快照可重载'),
                  tone: err != null
                      ? KansoStatusKind.error
                      : (latest.connectionState ==
                              KansoConnectionVisualState.connected
                          ? KansoStatusKind.good
                          : KansoStatusKind.neutral),
                );
              }());
              return null;
            },
          ),
        },
        child: Focus(
          autofocus: true,
          child: Scaffold(
            backgroundColor: t.canvas,
            body: SafeArea(
              child: isWide
                  ? Row(
                      children: <Widget>[
                        _DesktopSidebar(
                          collapsed: state.settings.sidebarCollapsed,
                          selectedIndex: _selectedIndex,
                          destinations: _primaryDestinations,
                          connectionState: state.connectionState,
                          activeGen: state.activeGen,
                          ruleCount: state.ruleCount,
                          downBps: state.downBps,
                          onSelect: _selectIndex,
                          onOpenPalette: _openQuickCommandPalette,
                          onToggleCollapse: () => notifier.updateSettings(
                            (s) => s.copyWith(
                              sidebarCollapsed: !s.sidebarCollapsed,
                            ),
                          ),
                          onOpenTrayMode: widget.onRequestTrayMode,
                        ),
                        VerticalDivider(
                          width: KansoRadii.hairlineWidth(context),
                          color: t.borderHairline,
                        ),
                        Expanded(
                          child: _AmbientWorkspaceBackdrop(
                            connectionState: state.connectionState,
                            child: Column(
                              children: <Widget>[
                                if (!kIsWeb &&
                                    Platform.isWindows &&
                                    !Platform.environment
                                        .containsKey('FLUTTER_TEST'))
                                  _CustomWindowBar(
                                    onOpenTrayMode: widget.onRequestTrayMode,
                                    onBeforeClose: () => ref
                                        .read(kansoAppProvider.notifier)
                                        .stopProxyAndRestore(),
                                  ),
                                Expanded(child: contentStack),
                              ],
                            ),
                          ),
                        ),
                      ],
                    )
                  : _AmbientWorkspaceBackdrop(
                      connectionState: state.connectionState,
                      child: Stack(
                        children: <Widget>[
                          NotificationListener<ScrollNotification>(
                            onNotification: _onScroll,
                            child: contentStack,
                          ),
                          Positioned(
                            left: 0,
                            right: 0,
                            bottom: KansoSpacing.s16,
                            child: Center(
                              child: KansoGlassBar(
                                destinations: <KansoBarDestination>[
                                  ..._primaryDestinations,
                                  const KansoBarDestination(
                                    icon: Icons.settings_outlined,
                                    selectedIcon: Icons.settings_rounded,
                                    label: '设置',
                                  ),
                                ],
                                selectedIndex: _selectedIndex,
                                onSelected: _selectIndex,
                                minimized: _barMinimized,
                                materialMode: state.settings.glassMode,
                                reduceTransparency: widget.reduceTransparency,
                                motionTier: state.settings.motionTier,
                              ),
                            ),
                          ),
                        ],
                      ),
                    ),
            ),
          ),
        ),
      ),
    );
  }
}

class _DesktopSidebar extends StatelessWidget {
  const _DesktopSidebar({
    required this.collapsed,
    required this.selectedIndex,
    required this.destinations,
    required this.connectionState,
    required this.activeGen,
    required this.ruleCount,
    required this.downBps,
    required this.onSelect,
    required this.onOpenPalette,
    required this.onToggleCollapse,
    this.onOpenTrayMode,
  });

  final bool collapsed;
  final int selectedIndex;
  final List<KansoBarDestination> destinations;
  final KansoConnectionVisualState connectionState;
  final int activeGen;
  final int ruleCount;
  final int? downBps;
  final ValueChanged<int> onSelect;
  final VoidCallback onOpenPalette;
  final VoidCallback onToggleCollapse;
  final VoidCallback? onOpenTrayMode;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final width = collapsed
        ? KansoSpacing.sidebarCollapsed
        : KansoSpacing.sidebarExpanded;

    return AnimatedContainer(
      duration: KansoMotion.durationFast,
      curve: KansoMotion.curveEaseOut,
      width: width,
      color: t.canvas,
      padding: const EdgeInsets.symmetric(
        horizontal: 6,
        vertical: KansoSpacing.s12,
      ),
      child: Column(
        crossAxisAlignment:
            collapsed ? CrossAxisAlignment.center : CrossAxisAlignment.stretch,
        children: <Widget>[
          Row(
            mainAxisAlignment:
                collapsed ? MainAxisAlignment.center : MainAxisAlignment.start,
            children: <Widget>[
              if (collapsed)
                KansoAnimatedPress(
                  onTap: onToggleCollapse,
                  child: Tooltip(
                    message: '展开侧栏',
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      children: <Widget>[
                        ClipRRect(
                          borderRadius: BorderRadius.circular(9),
                          child: Image.asset(
                            'assets/icons/kanso_logo_dark.png',
                            width: 30,
                            height: 30,
                            errorBuilder: (_, _, _) => Icon(
                              Icons.blur_on_rounded,
                              size: 22,
                              color: t.accent,
                            ),
                          ),
                        ),
                        const SizedBox(height: 3),
                        Text(
                          'Kanso',
                          style: KansoTypography.badgeMicro(t.textSecondary)
                              .copyWith(
                            fontSize: 9.5,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                      ],
                    ),
                  ),
                )
              else ...<Widget>[
                const SizedBox(width: 6),
                ClipRRect(
                  borderRadius: BorderRadius.circular(7),
                  child: Image.asset(
                    'assets/icons/kanso_logo_dark.png',
                    width: 26,
                    height: 26,
                    errorBuilder: (_, _, _) => Icon(
                      Icons.blur_on_rounded,
                      size: 20,
                      color: t.accent,
                    ),
                  ),
                ),
                const SizedBox(width: 10),
                Text('Kanso', style: KansoTypography.titleSection(t.textPrimary)),
                const Spacer(),
                IconButton(
                  iconSize: 18,
                  tooltip: '折叠侧栏',
                  onPressed: onToggleCollapse,
                  icon: Icon(
                    Icons.chevron_left_rounded,
                    color: t.textSecondary,
                  ),
                ),
              ],
            ],
          ),
          const SizedBox(height: KansoSpacing.s12),
          for (var i = 0; i < destinations.length; i++)
            _SidebarItem(
              icon: i == selectedIndex
                  ? destinations[i].selectedIcon
                  : destinations[i].icon,
              label: destinations[i].label,
              selected: i == selectedIndex,
              collapsed: collapsed,
              onTap: () => onSelect(i),
            ),
          const Spacer(),
          if (onOpenTrayMode != null)
            _SidebarItem(
              icon: Icons.picture_in_picture_alt_outlined,
              label: '托盘速控',
              selected: false,
              collapsed: collapsed,
              onTap: onOpenTrayMode!,
            ),
          _SidebarItem(
            icon: selectedIndex == 4
                ? Icons.settings_rounded
                : Icons.settings_outlined,
            label: '设置',
            selected: selectedIndex == 4,
            collapsed: collapsed,
            onTap: () => onSelect(4),
          ),
          if (!collapsed) ...<Widget>[
            const SizedBox(height: KansoSpacing.s8),
            Tooltip(
              message: connectionState == KansoConnectionVisualState.connected
                  ? 'Xo 内核运行中 · gen $activeGen · $ruleCount 条规则（点击打开快速指令）'
                  : 'Xo 纯 Rust 代理内核（点击打开快速指令）',
              child: KansoAnimatedPress(
                onTap: onOpenPalette,
                child: Container(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 10,
                    vertical: 8,
                  ),
                  decoration: BoxDecoration(
                    color: t.surfaceElevated,
                  borderRadius: BorderRadius.circular(KansoRadii.control),
                  border: Border.all(
                    color: connectionState ==
                            KansoConnectionVisualState.connected
                        ? t.accent.withValues(alpha: 0.35)
                        : t.borderHairline,
                    width: KansoRadii.hairlineWidth(context),
                  ),
                ),
                child: Row(
                  children: <Widget>[
                    ClipRRect(
                      borderRadius: BorderRadius.circular(6),
                      child: Image.asset(
                        'assets/icons/xo_core_badge_dark.png',
                        width: 22,
                        height: 22,
                        errorBuilder: (_, _, _) => Icon(
                          Icons.memory_rounded,
                          size: 16,
                          color: t.accent,
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          Row(
                            children: <Widget>[
                              Text(
                                'Xo Kernel',
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style:
                                    KansoTypography.bodySecondary(t.textPrimary)
                                        .copyWith(
                                  fontWeight: FontWeight.w600,
                                  fontSize: 12,
                                ),
                              ),
                              const SizedBox(width: 5),
                              KansoPulseDot(
                                size: 6.5,
                                active: connectionState ==
                                        KansoConnectionVisualState.connected ||
                                    connectionState ==
                                        KansoConnectionVisualState.connecting,
                                color: switch (connectionState) {
                                  KansoConnectionVisualState.connected =>
                                    t.statusGood,
                                  KansoConnectionVisualState.connecting =>
                                    t.statusWarn,
                                  KansoConnectionVisualState.error =>
                                    t.statusError,
                                  KansoConnectionVisualState.disconnected =>
                                    t.textTertiary,
                                },
                              ),
                            ],
                          ),
                          Text(
                            connectionState ==
                                    KansoConnectionVisualState.connected
                                ? 'gen $activeGen · ↓ ${formatKansoRate(downBps)}'
                                : 'Pure Rust · 待机',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: KansoTypography.codeMono(
                              connectionState ==
                                      KansoConnectionVisualState.connected
                                  ? t.accent
                                  : t.textTertiary,
                            ).copyWith(fontSize: 10),
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
              ),
              ),
            ),
          ] else ...<Widget>[
            const SizedBox(height: KansoSpacing.s8),
            Tooltip(
              message: 'powered by Xo · Pure Rust',
              child: ClipRRect(
                borderRadius: BorderRadius.circular(7),
                child: Image.asset(
                  'assets/icons/xo_core_badge_dark.png',
                  width: 26,
                  height: 26,
                  errorBuilder: (_, _, _) => Icon(
                    Icons.memory_rounded,
                    size: 18,
                    color: t.accent,
                  ),
                ),
              ),
            ),
          ],
        ],
      ),
    );
  }
}

class _SidebarItem extends StatefulWidget {
  const _SidebarItem({
    required this.icon,
    required this.label,
    required this.selected,
    required this.collapsed,
    required this.onTap,
  });

  final IconData icon;
  final String label;
  final bool selected;
  final bool collapsed;
  final VoidCallback onTap;

  @override
  State<_SidebarItem> createState() => _SidebarItemState();
}

class _SidebarItemState extends State<_SidebarItem> {
  bool _down = false;
  bool _hovered = false;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final disableAnim = MediaQuery.disableAnimationsOf(context);
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 3),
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
            widget.onTap();
          },
          child: AnimatedScale(
            scale: (_down && !disableAnim) ? 0.93 : 1.0,
            duration: disableAnim
                ? Duration.zero
                : (_down
                    ? KansoMotion.durationPress
                    : const Duration(milliseconds: 210)),
            curve: _down ? KansoMotion.curveEaseOut : Curves.easeOutBack,
            child: widget.collapsed
                ? SizedBox(
                    height: 54,
                    child: Stack(
                      alignment: Alignment.center,
                      children: <Widget>[
                        Positioned(
                          left: 0,
                          child: AnimatedContainer(
                            duration: disableAnim
                                ? Duration.zero
                                : KansoMotion.durationFast,
                            curve: Curves.easeOutBack,
                            width: 3,
                            height: widget.selected ? 18 : 0,
                            decoration: BoxDecoration(
                              color: widget.selected
                                  ? t.accent
                                  : KansoColors.transparent,
                              borderRadius:
                                  BorderRadius.circular(KansoRadii.pill),
                            ),
                          ),
                        ),
                        Column(
                          mainAxisSize: MainAxisSize.min,
                          children: <Widget>[
                            AnimatedContainer(
                              duration: disableAnim
                                  ? Duration.zero
                                  : KansoMotion.durationFast,
                              width: 44,
                              height: 32,
                              decoration: BoxDecoration(
                                color: widget.selected
                                    ? t.surfaceSubtle
                                    : (_hovered
                                        ? t.surface
                                        : KansoColors.transparent),
                                borderRadius: BorderRadius.circular(12),
                              ),
                              child: Icon(
                                widget.icon,
                                size: 19,
                                color: widget.selected
                                    ? t.accent
                                    : t.textSecondary,
                              ),
                            ),
                            const SizedBox(height: 3),
                            Text(
                              widget.label,
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: KansoTypography.badgeMicro(
                                widget.selected ? t.textPrimary : t.textTertiary,
                              ).copyWith(
                                fontSize: 10.5,
                                fontWeight: widget.selected
                                    ? FontWeight.w600
                                    : FontWeight.w500,
                              ),
                            ),
                          ],
                        ),
                      ],
                    ),
                  )
                : AnimatedContainer(
                    duration:
                        disableAnim ? Duration.zero : KansoMotion.durationFast,
                    curve: KansoMotion.curveEaseOut,
                    height: 40,
                    padding: const EdgeInsets.symmetric(horizontal: 12),
                    alignment: Alignment.centerLeft,
                    decoration: BoxDecoration(
                      color: widget.selected
                          ? t.surfaceSubtle
                          : (_hovered ? t.surface : KansoColors.transparent),
                      borderRadius: BorderRadius.circular(KansoRadii.control),
                    ),
                    child: Row(
                      children: <Widget>[
                        AnimatedContainer(
                          duration: disableAnim
                              ? Duration.zero
                              : KansoMotion.durationFast,
                          curve: Curves.easeOutBack,
                          width: 3,
                          height: widget.selected ? 16 : 0,
                          margin: const EdgeInsets.only(right: 9),
                          decoration: BoxDecoration(
                            color: widget.selected
                                ? t.accent
                                : KansoColors.transparent,
                            borderRadius:
                                BorderRadius.circular(KansoRadii.pill),
                          ),
                        ),
                        Icon(
                          widget.icon,
                          size: 18,
                          color: widget.selected ? t.accent : t.textSecondary,
                        ),
                        const SizedBox(width: 10),
                        Expanded(
                          child: Text(
                            widget.label,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: KansoTypography.bodyPrimary(
                              widget.selected ? t.textPrimary : t.textSecondary,
                            ).copyWith(
                              fontSize: 13.5,
                              fontWeight: widget.selected
                                  ? FontWeight.w600
                                  : FontWeight.w400,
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

class _CustomWindowBar extends StatefulWidget {
  const _CustomWindowBar({
    this.onOpenTrayMode,
    this.onBeforeClose,
  });

  final VoidCallback? onOpenTrayMode;
  final Future<void> Function()? onBeforeClose;

  @override
  State<_CustomWindowBar> createState() => _CustomWindowBarState();
}

class _CustomWindowBarState extends State<_CustomWindowBar>
    with WidgetsBindingObserver {
  bool _pinned = false;
  bool _isMaximized = false;
  bool _hasUpdate = false;
  final GlobalKey _updateBtnKey = GlobalKey();
  Timer? _boundsSaveTimer;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    try {
      _isMaximized = WindowManager.instance.getCurrent()?.isMaximized ?? false;
    } catch (_) {
      // Ignore on unsupported hosts.
    }
  }

  @override
  void dispose() {
    _boundsSaveTimer?.cancel();
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  @override
  void didChangeMetrics() {
    _boundsSaveTimer?.cancel();
    _boundsSaveTimer = Timer(const Duration(milliseconds: 600), () {
      unawaited(KansoWindowBoundsStore.saveCurrent());
    });
  }

  void _openUpdateCard() {
    showKansoAnchoredPopover<void>(
      context: context,
      anchorKey: _updateBtnKey,
      width: 390,
      title: '检查与在线更新',
      child: KansoUpdateCard(
        onHasUpdate: (has) {
          if (mounted && _hasUpdate != has) {
            setState(() => _hasUpdate = has);
          }
        },
      ),
    );
  }

  void _togglePin() {
    final next = !_pinned;
    try {
      final w = WindowManager.instance.getCurrent();
      if (w != null) {
        w.isAlwaysOnTop = next;
      }
    } catch (_) {
      // Ignore on unsupported hosts.
    }
    setState(() => _pinned = next);
  }

  void _minimize() {
    try {
      WindowManager.instance.getCurrent()?.minimize();
    } catch (_) {}
  }

  void _toggleMaximize() {
    try {
      final w = WindowManager.instance.getCurrent();
      if (w == null) return;
      if (w.isMaximized) {
        w.unmaximize();
        setState(() => _isMaximized = false);
      } else {
        w.maximize();
        setState(() => _isMaximized = true);
      }
    } catch (_) {}
  }

  Future<void> _close() async {
    _boundsSaveTimer?.cancel();
    try {
      await KansoWindowBoundsStore.saveCurrent();
    } catch (_) {}
    try {
      await widget.onBeforeClose?.call();
    } catch (_) {}
    try {
      WindowManager.instance.getCurrent()?.close();
    } catch (_) {}
  }

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final brightness = t.isDark ? Brightness.dark : Brightness.light;
    return SizedBox(
      height: 32,
      child: Row(
        children: <Widget>[
          Expanded(
            child: DragToMoveArea(
              child: GestureDetector(
                behavior: HitTestBehavior.translucent,
                onDoubleTap: _toggleMaximize,
                child: const SizedBox.expand(),
              ),
            ),
          ),
          IconButton(
            key: _updateBtnKey,
            iconSize: 13,
            visualDensity: VisualDensity.compact,
            tooltip: _hasUpdate ? '发现新版本，点击更新' : '检查在线更新',
            onPressed: _openUpdateCard,
            icon: Stack(
              clipBehavior: Clip.none,
              children: <Widget>[
                Icon(
                  Icons.system_update_alt_rounded,
                  color: _hasUpdate ? t.accent : t.textTertiary,
                ),
                if (_hasUpdate)
                  Positioned(
                    right: -2,
                    top: -2,
                    child: Container(
                      width: 6,
                      height: 6,
                      decoration: BoxDecoration(
                        color: t.accent,
                        shape: BoxShape.circle,
                      ),
                    ),
                  ),
              ],
            ),
          ),
          IconButton(
            iconSize: 13,
            visualDensity: VisualDensity.compact,
            tooltip: _pinned ? '取消置顶' : '窗口置顶',
            onPressed: _togglePin,
            icon: Icon(
              _pinned ? Icons.push_pin_rounded : Icons.push_pin_outlined,
              color: _pinned ? t.accent : t.textTertiary,
            ),
          ),
          if (widget.onOpenTrayMode != null)
            IconButton(
              iconSize: 13,
              visualDensity: VisualDensity.compact,
              tooltip: '托盘速控模式',
              onPressed: widget.onOpenTrayMode,
              icon: Icon(
                Icons.picture_in_picture_alt_outlined,
                color: t.textTertiary,
              ),
            ),
          SizedBox(
            width: 44,
            height: 32,
            child: WindowCaptionButton.minimize(
              brightness: brightness,
              onPressed: _minimize,
            ),
          ),
          SizedBox(
            width: 44,
            height: 32,
            child: _isMaximized
                ? WindowCaptionButton.unmaximize(
                    brightness: brightness,
                    onPressed: _toggleMaximize,
                  )
                : WindowCaptionButton.maximize(
                    brightness: brightness,
                    onPressed: _toggleMaximize,
                  ),
          ),
          SizedBox(
            width: 44,
            height: 32,
            child: WindowCaptionButton.close(
              brightness: brightness,
              onPressed: _close,
            ),
          ),
        ],
      ),
    );
  }
}

class _NavIntent extends Intent {
  const _NavIntent(this.index);
  final int index;
}

class _PaletteIntent extends Intent {
  const _PaletteIntent();
}

class _ReloadIntent extends Intent {
  const _ReloadIntent();
}

class _CommandPaletteSheet extends ConsumerStatefulWidget {
  const _CommandPaletteSheet({
    required this.onNavigate,
    required this.onHotReload,
  });

  final void Function(int idx, {int? insightsTab}) onNavigate;
  final Future<void> Function() onHotReload;

  @override
  ConsumerState<_CommandPaletteSheet> createState() =>
      _CommandPaletteSheetState();
}

class _CommandPaletteSheetState extends ConsumerState<_CommandPaletteSheet> {
  final _queryCtrl = TextEditingController();
  String _q = '';

  @override
  void dispose() {
    _queryCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final state = ref.watch(kansoAppProvider);
    final notifier = ref.read(kansoAppProvider.notifier);
    final lower = _q.trim().toLowerCase();

    final actions = <({
      IconData icon,
      String title,
      String subtitle,
      VoidCallback onTap,
    })>[
      (
        icon: Icons.power_settings_new_rounded,
        title: state.connectionState == KansoConnectionVisualState.connected
            ? '断开代理'
            : '启动代理',
        subtitle: state.activeNodeName ?? '需先导入可用节点',
        onTap: () {
          Navigator.of(context).pop();
          unawaited(notifier.toggleConnection());
        },
      ),
      (
        icon: Icons.sync_rounded,
        title: '热重载规则与节点 (Ctrl+R)',
        subtitle: '无感切换 ArcSwap 快照（不断开现有连接）',
        onTap: () => unawaited(widget.onHotReload()),
      ),
      (
        icon: Icons.speed_rounded,
        title: '并发测延迟（全部节点）',
        subtitle: '4 路并发 TLS 1.3 端到端探测',
        onTap: () {
          Navigator.of(context).pop();
          unawaited(notifier.probeAllNodes(measureSpeed: false));
        },
      ),
      (
        icon: Icons.refresh_rounded,
        title: '刷新出口 IP 与连通性',
        subtitle: '重测公网出口、Google 与 GitHub',
        onTap: () {
          Navigator.of(context).pop();
          unawaited(notifier.refreshIpInfo());
          unawaited(notifier.probeServices());
        },
      ),
      for (final mode in KansoRunMode.values)
        (
          icon: Icons.alt_route_rounded,
          title: '切换模式：${mode.label}',
          subtitle: state.runMode == mode ? '当前已启用' : '实时热切换',
          onTap: () {
            Navigator.of(context).pop();
            unawaited(notifier.setRunMode(mode));
          },
        ),
      for (final n in state.nodes.take(8))
        (
          icon: Icons.public_rounded,
          title: '切换节点：${n.displayName}',
          subtitle: '${n.protocol} · ${n.transport}',
          onTap: () {
            Navigator.of(context).pop();
            unawaited(notifier.selectActiveNode(n));
          },
        ),
      (
        icon: Icons.dashboard_outlined,
        title: '前往 仪表盘',
        subtitle: 'Ctrl+1',
        onTap: () => widget.onNavigate(0),
      ),
      (
        icon: Icons.dns_outlined,
        title: '前往 节点',
        subtitle: 'Ctrl+2',
        onTap: () => widget.onNavigate(1),
      ),
      (
        icon: Icons.insights_outlined,
        title: '前往 洞察 / 规则模拟',
        subtitle: 'Ctrl+3',
        onTap: () => widget.onNavigate(2, insightsTab: 2),
      ),
      (
        icon: Icons.extension_outlined,
        title: '前往 扩展 / 覆写规则',
        subtitle: 'Ctrl+4',
        onTap: () => widget.onNavigate(3),
      ),
      (
        icon: Icons.settings_outlined,
        title: '打开 设置',
        subtitle: 'Ctrl+,',
        onTap: () => widget.onNavigate(4),
      ),
    ];

    final filtered = lower.isEmpty
        ? actions
        : actions
            .where(
              (a) =>
                  a.title.toLowerCase().contains(lower) ||
                  a.subtitle.toLowerCase().contains(lower),
            )
            .toList(growable: false);

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        TextField(
          controller: _queryCtrl,
          autofocus: true,
          onChanged: (v) => setState(() => _q = v),
          decoration: InputDecoration(
            hintText: '搜索命令、模式或节点名称…',
            prefixIcon: const Icon(Icons.search_rounded, size: 18),
            isDense: true,
            filled: true,
            fillColor: t.surfaceSubtle,
            border: OutlineInputBorder(
              borderRadius: BorderRadius.circular(KansoRadii.control),
              borderSide: BorderSide.none,
            ),
          ),
        ),
        const SizedBox(height: KansoSpacing.s12),
        ConstrainedBox(
          constraints: const BoxConstraints(maxHeight: 340),
          child: filtered.isEmpty
              ? Padding(
                  padding: const EdgeInsets.symmetric(vertical: 28),
                  child: Center(
                    child: Text(
                      '未找到匹配指令',
                      style: KansoTypography.bodySecondary(t.textTertiary),
                    ),
                  ),
                )
              : ListView.builder(
                  shrinkWrap: true,
                  itemCount: filtered.length,
                  itemBuilder: (_, i) {
                    final item = filtered[i];
                    return KansoSettingsRow(
                      leading: Container(
                        width: 30,
                        height: 30,
                        decoration: BoxDecoration(
                          color: t.accentSoft,
                          borderRadius:
                              BorderRadius.circular(KansoRadii.control),
                        ),
                        child: Icon(item.icon, size: 16, color: t.accent),
                      ),
                      title: item.title,
                      subtitle: item.subtitle,
                      onTap: item.onTap,
                    );
                  },
                ),
        ),
      ],
    );
  }
}

/// Clean solid architectural workspace canvas (zero glass blur / neon glow).
class _AmbientWorkspaceBackdrop extends StatelessWidget {
  const _AmbientWorkspaceBackdrop({
    required this.connectionState,
    required this.child,
  });

  final KansoConnectionVisualState connectionState;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    return Material(
      color: t.canvas,
      child: child,
    );
  }
}
