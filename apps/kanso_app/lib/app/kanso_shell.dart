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
import '../state/kanso_providers.dart';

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
      title: '快速指令 (Ctrl+K)',
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          ListTile(
            leading: const Icon(Icons.dashboard_outlined),
            title: const Text('前往 总览'),
            onTap: () {
              Navigator.of(context).pop();
              _selectIndex(0);
            },
          ),
          ListTile(
            leading: const Icon(Icons.dns_outlined),
            title: const Text('前往 节点'),
            onTap: () {
              Navigator.of(context).pop();
              _selectIndex(1);
            },
          ),
          ListTile(
            leading: const Icon(Icons.insights_outlined),
            title: const Text('前往 洞察 / 规则模拟'),
            onTap: () {
              Navigator.of(context).pop();
              setState(() {
                _insightsInitialTab = 2;
                _selectedIndex = 2;
              });
            },
          ),
          ListTile(
            leading: const Icon(Icons.settings_outlined),
            title: const Text('打开 设置'),
            onTap: () {
              Navigator.of(context).pop();
              _selectIndex(4);
            },
          ),
        ],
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
                KansoMotion.durationFast,
                tier: state.settings.motionTier,
              ),
              curve: KansoMotion.curveEaseOut,
              child: pages[i],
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
              KansoToast.show(
                context,
                message: '已请求核对配置版本 (gen ${state.activeGen})',
              );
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
                  ? Column(
                      children: <Widget>[
                        if (!kIsWeb &&
                            Platform.isWindows &&
                            !Platform.environment.containsKey('FLUTTER_TEST'))
                          _CustomWindowBar(
                            onOpenTrayMode: widget.onRequestTrayMode,
                            onBeforeClose: () =>
                                ref.read(kansoAppProvider.notifier).stopProxyAndRestore(),
                          ),
                        Expanded(
                          child: Row(
                            children: <Widget>[
                              _DesktopSidebar(
                                collapsed: state.settings.sidebarCollapsed,
                                selectedIndex: _selectedIndex,
                                destinations: _primaryDestinations,
                                onSelect: _selectIndex,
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
                              Expanded(child: contentStack),
                            ],
                          ),
                        ),
                      ],
                    )
                  : Stack(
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
    );
  }
}

class _DesktopSidebar extends StatelessWidget {
  const _DesktopSidebar({
    required this.collapsed,
    required this.selectedIndex,
    required this.destinations,
    required this.onSelect,
    required this.onToggleCollapse,
    this.onOpenTrayMode,
  });

  final bool collapsed;
  final int selectedIndex;
  final List<KansoBarDestination> destinations;
  final ValueChanged<int> onSelect;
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
      color: t.surface,
      padding: const EdgeInsets.symmetric(
        horizontal: KansoSpacing.s8,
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
                InkWell(
                  borderRadius: BorderRadius.circular(8),
                  onTap: onToggleCollapse,
                  child: Tooltip(
                    message: '展开侧栏',
                    child: ClipRRect(
                      borderRadius: BorderRadius.circular(8),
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
            Container(
              padding: const EdgeInsets.symmetric(
                horizontal: 10,
                vertical: 8,
              ),
              decoration: BoxDecoration(
                color: t.surfaceElevated,
                borderRadius: BorderRadius.circular(KansoRadii.control),
                border: Border.all(
                  color: t.borderHairline,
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
                        Text(
                          'Xo Kernel',
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: KansoTypography.bodySecondary(t.textPrimary)
                              .copyWith(fontWeight: FontWeight.w600, fontSize: 12),
                        ),
                        Text(
                          'Pure Rust',
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: KansoTypography.codeMono(t.textTertiary)
                              .copyWith(fontSize: 10),
                        ),
                      ],
                    ),
                  ),
                ],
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

class _SidebarItem extends StatelessWidget {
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
  Widget build(BuildContext context) {
    final t = context.kanso;
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 2),
      child: Tooltip(
        message: collapsed ? label : '',
        child: Material(
          color: selected ? t.accentSoft : KansoColors.transparent,
          borderRadius: BorderRadius.circular(KansoRadii.control),
          child: InkWell(
            onTap: onTap,
            borderRadius: BorderRadius.circular(KansoRadii.control),
            child: Container(
              height: KansoSpacing.primaryControlHeight,
              padding: EdgeInsets.symmetric(horizontal: collapsed ? 0 : 12),
              alignment: collapsed ? Alignment.center : Alignment.centerLeft,
              child: Row(
                mainAxisSize: collapsed ? MainAxisSize.min : MainAxisSize.max,
                children: <Widget>[
                  Icon(
                    icon,
                    size: 18,
                    color: selected ? t.accent : t.textSecondary,
                  ),
                  if (!collapsed) ...<Widget>[
                    const SizedBox(width: 10),
                    Expanded(
                      child: Text(
                        label,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: KansoTypography.bodyPrimary(
                          selected ? t.accent : t.textPrimary,
                        ).copyWith(
                          fontWeight:
                              selected ? FontWeight.w600 : FontWeight.w400,
                        ),
                      ),
                    ),
                  ],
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
  const _CustomWindowBar({this.onOpenTrayMode, this.onBeforeClose});

  final VoidCallback? onOpenTrayMode;
  final Future<void> Function()? onBeforeClose;

  @override
  State<_CustomWindowBar> createState() => _CustomWindowBarState();
}

class _CustomWindowBarState extends State<_CustomWindowBar> {
  bool _pinned = false;
  bool _isMaximized = false;

  @override
  void initState() {
    super.initState();
    try {
      _isMaximized = WindowManager.instance.getCurrent()?.isMaximized ?? false;
    } catch (_) {
      // Ignore on unsupported hosts.
    }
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
    return Container(
      height: 36,
      decoration: BoxDecoration(
        color: t.surface,
        border: Border(
          bottom: BorderSide(
            color: t.borderHairline,
            width: KansoRadii.hairlineWidth(context),
          ),
        ),
      ),
      child: Row(
        children: <Widget>[
          Expanded(
            child: DragToMoveArea(
              child: GestureDetector(
                behavior: HitTestBehavior.translucent,
                onDoubleTap: _toggleMaximize,
                child: Padding(
                  padding: const EdgeInsets.symmetric(horizontal: 12),
                  child: Row(
                    children: <Widget>[
                      ClipRRect(
                        borderRadius: BorderRadius.circular(5),
                        child: Image.asset(
                          'assets/icons/kanso_logo_dark.png',
                          width: 16,
                          height: 16,
                          errorBuilder: (_, _, _) => const SizedBox.shrink(),
                        ),
                      ),
                      const SizedBox(width: 8),
                      Text(
                        'Kanso',
                        style: KansoTypography.bodySecondary(t.textSecondary)
                            .copyWith(fontSize: 12, fontWeight: FontWeight.w600),
                      ),
                      const SizedBox(width: 6),
                      Text(
                        '· powered by Xo',
                        style: KansoTypography.bodySecondary(t.textTertiary)
                            .copyWith(fontSize: 11),
                      ),
                    ],
                  ),
                ),
              ),
            ),
          ),
          IconButton(
            iconSize: 14,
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
              iconSize: 14,
              visualDensity: VisualDensity.compact,
              tooltip: '托盘速控模式',
              onPressed: widget.onOpenTrayMode,
              icon: Icon(
                Icons.picture_in_picture_alt_outlined,
                color: t.textTertiary,
              ),
            ),
          SizedBox(
            width: 46,
            height: 36,
            child: WindowCaptionButton.minimize(
              brightness: brightness,
              onPressed: _minimize,
            ),
          ),
          SizedBox(
            width: 46,
            height: 36,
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
            width: 46,
            height: 36,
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
