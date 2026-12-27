import 'dart:async';
import 'dart:io' show Platform;

import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';
import 'package:package_info_plus/package_info_plus.dart';
import 'package:window_manager/window_manager.dart';

import '../design/kanso_design.dart';
import '../features/extensions/kanso_extensions_page.dart';
import '../features/groups/kanso_groups_page.dart';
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
  int _previousIndex = 0;
  int _transitionTick = 0;
  int _insightsInitialTab = 0;
  bool _barMinimized = false;
  double _accumScrollDelta = 0;

  static const List<({String title, String en})> _pageRouteMeta =
      <({String title, String en})>[
    (title: '总览', en: 'OVERVIEW'),
    (title: '节点', en: 'NODES'),
    (title: '策略组', en: 'GROUPS'),
    (title: '洞察', en: 'INSIGHTS'),
    (title: '扩展', en: 'EXTENSIONS'),
    (title: '设置', en: 'SETTINGS'),
  ];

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
      icon: Icons.account_tree_outlined,
      selectedIcon: Icons.account_tree_rounded,
      label: '策略组',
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
        _previousIndex = _selectedIndex;
        _selectedIndex = idx;
        _transitionTick++;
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
              _selectedIndex = 3;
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
          _previousIndex = _selectedIndex;
          _selectedIndex = 3;
          _transitionTick++;
        }),
        onOpenTimeline: () => setState(() {
          _insightsInitialTab = 0;
          _previousIndex = _selectedIndex;
          _selectedIndex = 3;
          _transitionTick++;
        }),
        onOpenNodes: () => _selectIndex(1),
        onOpenGroups: () => _selectIndex(2),
        onOpenCommandPalette: _openQuickCommandPalette,
      ),
      const KansoNodesPage(),
      const KansoGroupsPage(),
      KansoInsightsPage(
        key: ValueKey<int>(_insightsInitialTab),
        initialTab: _insightsInitialTab,
      ),
      const KansoExtensionsPage(),
      const KansoSettingsPage(),
    ];

    final routeMeta = _pageRouteMeta[_selectedIndex.clamp(0, 5)];
    final contentStack = Stack(
      fit: StackFit.expand,
      children: <Widget>[
        KansoPageTransition(
          childKey: ValueKey<int>(_selectedIndex),
          pageIndex: _selectedIndex,
          direction: _selectedIndex >= _previousIndex ? 1 : -1,
          motionTier: state.settings.motionTier,
          child: pages[_selectedIndex],
        ),
        KansoRouteTransitionHud(
          transitionTick: _transitionTick,
          indexLabel: '0${_selectedIndex + 1}',
          title: routeMeta.title,
          subtitle: routeMeta.en,
          motionTier: state.settings.motionTier,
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
      const SingleActivator(LogicalKeyboardKey.digit5, control: true):
          const _NavIntent(4),
      const SingleActivator(LogicalKeyboardKey.comma, control: true):
          const _NavIntent(5),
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
                            bottom: KansoSpacing.s12,
                            child: (!kIsWeb &&
                                    Platform.isIOS &&
                                    !Platform.environment
                                        .containsKey('FLUTTER_TEST'))
                                ? KansoIosNativeLiquidGlassBar(
                                    selectedIndex: _selectedIndex,
                                    onSelected: _selectIndex,
                                    minimized: _barMinimized,
                                  )
                                : Center(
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
                                      materialMode: KansoGlassMaterialMode.solid,
                                      reduceTransparency: true,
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
                    message: 'Kanso · 展开侧栏',
                    child: Container(
                      width: 38,
                      height: 38,
                      alignment: Alignment.center,
                      decoration: ShapeDecoration(
                        color: t.surface,
                        shape: KansoShapes.squircle(
                          11,
                          side: BorderSide(
                            color: t.borderHairline,
                            width: KansoRadii.hairlineWidth(context),
                          ),
                        ),
                      ),
                      child: Icon(
                        Icons.menu_rounded,
                        size: 18,
                        color: t.textSecondary,
                      ),
                    ),
                  ),
                )
              else ...<Widget>[
                const SizedBox(width: 8),
                Text(
                  'Kanso',
                  style: KansoTypography.titleSection(t.textPrimary)
                      .copyWith(fontWeight: FontWeight.w700),
                ),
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
          // Sliding shared-element (`layoutId`) active indicator across primary nav items
          Stack(
            children: <Widget>[
              if (selectedIndex >= 0 && selectedIndex < destinations.length)
                AnimatedPositioned(
                  duration: MediaQuery.disableAnimationsOf(context)
                      ? Duration.zero
                      : const Duration(milliseconds: 280),
                  curve: Curves.easeOutBack,
                  top: selectedIndex * 50.0 + 3.0,
                  left: 0,
                  right: 0,
                  height: 44,
                  child: IgnorePointer(
                    child: Stack(
                      alignment: Alignment.centerLeft,
                      children: <Widget>[
                        Positioned.fill(
                          child: Container(
                            margin: EdgeInsets.symmetric(
                              horizontal: collapsed ? 4 : 2,
                            ),
                            decoration: ShapeDecoration(
                              color: t.surfaceElevated,
                              shape: KansoShapes.squircle(
                                11,
                                side: BorderSide(
                                  color: t.borderHairline,
                                  width: KansoRadii.hairlineWidth(context),
                                ),
                              ),
                            ),
                          ),
                        ),
                        Container(
                          width: 3.0,
                          height: 18,
                          decoration: BoxDecoration(
                            color: t.accent,
                            borderRadius:
                                BorderRadius.circular(KansoRadii.pill),
                          ),
                        ),
                      ],
                    ),
                  ),
                ),
              Column(
                mainAxisSize: MainAxisSize.min,
                children: <Widget>[
                  for (var i = 0; i < destinations.length; i++)
                    _SidebarItem(
                      icon: i == selectedIndex
                          ? destinations[i].selectedIcon
                          : destinations[i].icon,
                      label: destinations[i].label,
                      selected: i == selectedIndex,
                      collapsed: collapsed,
                      usesExternalIndicator: true,
                      onTap: () => onSelect(i),
                    ),
                ],
              ),
            ],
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
            icon: selectedIndex == 5
                ? Icons.settings_rounded
                : Icons.settings_outlined,
            label: '设置',
            selected: selectedIndex == 5,
            collapsed: collapsed,
            onTap: () => onSelect(5),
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
                    KansoStatusOrb(
                      state: connectionState,
                      size: 22,
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          Text(
                            'Xo Kernel',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: KansoTypography.bodySecondary(t.textPrimary)
                                .copyWith(
                              fontWeight: FontWeight.w600,
                              fontSize: 12,
                            ),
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
    this.usesExternalIndicator = false,
  });

  final IconData icon;
  final String label;
  final bool selected;
  final bool collapsed;
  final VoidCallback onTap;
  final bool usesExternalIndicator;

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
                ? Tooltip(
                    message: widget.label,
                    waitDuration: const Duration(milliseconds: 350),
                    child: SizedBox(
                      height: 44,
                      child: Stack(
                        alignment: Alignment.center,
                        children: <Widget>[
                          if (!widget.usesExternalIndicator)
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
                          AnimatedContainer(
                            duration: disableAnim
                                ? Duration.zero
                                : KansoMotion.durationFast,
                            width: 40,
                            height: 40,
                            decoration: ShapeDecoration(
                              color: (!widget.usesExternalIndicator &&
                                      widget.selected)
                                  ? t.surfaceElevated
                                  : (_hovered && !widget.selected
                                      ? t.surface
                                      : KansoColors.transparent),
                              shape: KansoShapes.squircle(
                                11,
                                side: (!widget.usesExternalIndicator &&
                                        widget.selected)
                                    ? BorderSide(
                                        color: t.borderHairline,
                                        width: KansoRadii.hairlineWidth(context),
                                      )
                                    : BorderSide.none,
                              ),
                            ),
                            child: Icon(
                              widget.icon,
                              size: 20,
                              color: widget.selected
                                  ? t.accent
                                  : (_hovered
                                      ? t.textPrimary
                                      : t.textSecondary),
                            ),
                          ),
                        ],
                      ),
                    ),
                  )
                : AnimatedContainer(
                    duration:
                        disableAnim ? Duration.zero : KansoMotion.durationFast,
                    curve: KansoMotion.curveEaseOut,
                    height: 44,
                    padding: const EdgeInsets.symmetric(horizontal: 12),
                    alignment: Alignment.centerLeft,
                    decoration: BoxDecoration(
                      color: (!widget.usesExternalIndicator && widget.selected)
                          ? t.surfaceElevated
                          : (_hovered && !widget.selected
                              ? t.surface
                              : KansoColors.transparent),
                      borderRadius: BorderRadius.circular(KansoRadii.control),
                    ),
                    child: Row(
                      children: <Widget>[
                        if (!widget.usesExternalIndicator)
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
    if (!kIsWeb && !Platform.environment.containsKey('FLUTTER_TEST')) {
      unawaited(_checkUpdateSilently());
    }
  }

  Future<void> _checkUpdateSilently() async {
    try {
      final info = await PackageInfo.fromPlatform();
      final rel = await fetchLatestKansoRelease();
      final newer = isKansoVersionNewer(info.version, rel.version);
      if (mounted && newer != _hasUpdate) {
        setState(() => _hasUpdate = newer);
      }
    } catch (_) {
      // Silent background check: ignore offline/timeout errors.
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
          if (_hasUpdate)
            IconButton(
              key: _updateBtnKey,
              iconSize: 13,
              visualDensity: VisualDensity.compact,
              tooltip: '发现新版本，点击在线更新',
              onPressed: _openUpdateCard,
              icon: Stack(
                clipBehavior: Clip.none,
                children: <Widget>[
                  Icon(
                    Icons.system_update_alt_rounded,
                    color: t.accent,
                  ),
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
        icon: Icons.account_tree_outlined,
        title: '打开 策略组',
        subtitle: 'Ctrl+3',
        onTap: () => widget.onNavigate(2),
      ),
      (
        icon: Icons.settings_outlined,
        title: '打开 设置',
        subtitle: 'Ctrl+,',
        onTap: () => widget.onNavigate(5),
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
