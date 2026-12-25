import 'dart:io' show Platform;
import 'dart:math' as math;

import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';
import 'package:window_manager/window_manager.dart';

import '../design/kanso_design.dart';
import '../state/kanso_models.dart';
import '../state/kanso_providers.dart';

/// Saved window geometry before switching into the single-window
/// `/tray-popover` quick panel (avoids experimental multi-window APIs).
@immutable
class KansoSavedWindowBounds {
  const KansoSavedWindowBounds({
    required this.bounds,
    required this.isMaximized,
  });

  final Rect bounds;
  final bool isMaximized;
}

/// Pure, testable geometry & debounce helper for Windows single-window tray mode:
/// - `lastBlurHideAt` ~200ms anti-reopen debounce
/// - Multi-monitor & non-integer DPI workspace bounds clamping
class KansoTrayGeometry {
  KansoTrayGeometry._();

  static const Size popoverSize = Size(320, 280);
  static const Duration blurReopenDebounce = Duration(milliseconds: 200);

  /// Returns true if a tray click arriving at [now] should be suppressed to
  /// avoid immediately reopening right after blur-hide.
  static bool shouldSuppressReopen({
    required DateTime? lastBlurHideAt,
    required DateTime now,
  }) {
    if (lastBlurHideAt == null) return false;
    return now.difference(lastBlurHideAt) < blurReopenDebounce;
  }

  /// Clamp a `320×280` popover near [anchor] strictly inside [workArea]
  /// (handles multi-monitor negative coordinates and non-integer DPI scaling).
  static Rect clampPopoverRect({
    required Offset anchor,
    required Rect workArea,
    Size size = popoverSize,
    double margin = 8,
  }) {
    final effW = math.min(size.width, math.max(0.0, workArea.width - margin * 2));
    final effH = math.min(size.height, math.max(0.0, workArea.height - margin * 2));
    var left = anchor.dx - effW / 2;
    var top = anchor.dy - effH - margin;
    if (top < workArea.top + margin) {
      top = anchor.dy + margin;
    }
    left = left.clamp(workArea.left + margin, workArea.right - effW - margin);
    top = top.clamp(workArea.top + margin, workArea.bottom - effH - margin);
    return Rect.fromLTWH(left, top, effW, effH);
  }
}

/// Redesigned sculpted floating quick-control mini-panel (`/tray-popover`).
///
/// Always stays compact (`maxWidth: 380`), supports drag-to-move, origin-anchored
/// node switching (hiding protocol/encryption details), live rate readouts,
/// System Proxy / LAN toggles, and one-click latency test & env copy.
class KansoTrayPopoverView extends ConsumerStatefulWidget {
  const KansoTrayPopoverView({
    super.key,
    required this.onExpandMainWindow,
    required this.onQuit,
  });

  final VoidCallback onExpandMainWindow;
  final VoidCallback onQuit;

  @override
  ConsumerState<KansoTrayPopoverView> createState() =>
      _KansoTrayPopoverViewState();
}

class _KansoTrayPopoverViewState extends ConsumerState<KansoTrayPopoverView> {
  final GlobalKey _nodeSwitchKey = GlobalKey();
  bool _probing = false;

  Future<void> _probeActive(KansoProxyNode? node) async {
    if (node == null || _probing) return;
    setState(() => _probing = true);
    try {
      await ref.read(kansoAppProvider.notifier).probeNode(node);
    } finally {
      if (mounted) setState(() => _probing = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final state = ref.watch(kansoAppProvider);
    final notifier = ref.read(kansoAppProvider.notifier);

    KansoProxyNode? active;
    for (final n in state.nodes) {
      if (n.displayName == state.activeNodeName) {
        active = n;
        break;
      }
    }
    active ??= state.nodes.isEmpty ? null : state.nodes.first;

    final isRunning =
        state.connectionState == KansoConnectionVisualState.connected;
    final statusColor = switch (state.connectionState) {
      KansoConnectionVisualState.connected => t.statusGood,
      KansoConnectionVisualState.connecting => t.accent,
      KansoConnectionVisualState.error => t.statusError,
      KansoConnectionVisualState.disconnected => t.textTertiary,
    };
    final statusLabel = switch (state.connectionState) {
      KansoConnectionVisualState.connected => '运行中',
      KansoConnectionVisualState.connecting => '连接中',
      KansoConnectionVisualState.error => '异常',
      KansoConnectionVisualState.disconnected => '未运行',
    };

    return Scaffold(
      backgroundColor: t.canvas,
      body: SafeArea(
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 380),
            child: Padding(
              padding: const EdgeInsets.fromLTRB(14, 10, 14, 14),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: <Widget>[
                  // Draggable mini header chrome
                  SizedBox(
                    height: 30,
                    child: Row(
                      children: <Widget>[
                        Expanded(
                          child: DragToMoveArea(
                            child: Row(
                              children: <Widget>[
                                ClipRRect(
                                  borderRadius: BorderRadius.circular(7),
                                  child: Image.asset(
                                    'assets/icons/kanso_logo_dark.png',
                                    width: 22,
                                    height: 22,
                                    errorBuilder: (_, _, _) => Icon(
                                      Icons.blur_on_rounded,
                                      size: 18,
                                      color: t.accent,
                                    ),
                                  ),
                                ),
                                const SizedBox(width: 8),
                                Text(
                                  'Kanso',
                                  style:
                                      KansoTypography.bodyPrimary(t.textPrimary)
                                          .copyWith(
                                    fontSize: 13.5,
                                    fontWeight: FontWeight.w700,
                                  ),
                                ),
                                const SizedBox(width: 8),
                                Container(
                                  padding: const EdgeInsets.symmetric(
                                    horizontal: 7,
                                    vertical: 2,
                                  ),
                                  decoration: BoxDecoration(
                                    color: statusColor.withValues(alpha: 0.14),
                                    borderRadius:
                                        BorderRadius.circular(KansoRadii.pill),
                                  ),
                                  child: Row(
                                    mainAxisSize: MainAxisSize.min,
                                    children: <Widget>[
                                      KansoPulseDot(
                                        color: statusColor,
                                        size: 5.5,
                                        active: isRunning,
                                        motionTier: state.settings.motionTier,
                                      ),
                                      const SizedBox(width: 5),
                                      Text(
                                        statusLabel,
                                        style: KansoTypography.badgeMicro(
                                          statusColor,
                                        ).copyWith(
                                          fontSize: 10.5,
                                          fontWeight: FontWeight.w600,
                                        ),
                                      ),
                                    ],
                                  ),
                                ),
                              ],
                            ),
                          ),
                        ),
                        IconButton(
                          iconSize: 15,
                          visualDensity: VisualDensity.compact,
                          tooltip: '返回主窗口',
                          onPressed: widget.onExpandMainWindow,
                          icon: Icon(
                            Icons.open_in_full_rounded,
                            color: t.textSecondary,
                          ),
                        ),
                        IconButton(
                          iconSize: 15,
                          visualDensity: VisualDensity.compact,
                          tooltip: '退出 Kanso',
                          onPressed: widget.onQuit,
                          icon: Icon(
                            Icons.power_settings_new_rounded,
                            color: t.textTertiary,
                          ),
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(height: 10),

                  // Hero node + power switch card
                  KansoSolidCard(
                    padding: const EdgeInsets.all(14),
                    child: Row(
                      children: <Widget>[
                        Expanded(
                          child: InkWell(
                            key: _nodeSwitchKey,
                            borderRadius: BorderRadius.circular(10),
                            onTap: state.nodes.isEmpty
                                ? null
                                : () => showKansoPopupMenu(
                                      context: context,
                                      anchorKey: _nodeSwitchKey,
                                      width: 240,
                                      actions: <KansoPopupAction>[
                                        for (final n in state.nodes.take(12))
                                          KansoPopupAction(
                                            icon: n.displayName ==
                                                    active?.displayName
                                                ? Icons.check_circle_rounded
                                                : Icons.public_rounded,
                                            label: n.displayName,
                                            selected: n.displayName ==
                                                active?.displayName,
                                            badge: n.rttMs != null
                                                ? '${n.rttMs} ms'
                                                : null,
                                            onTap: () =>
                                                notifier.selectActiveNode(n),
                                          ),
                                      ],
                                    ),
                            child: Padding(
                              padding: const EdgeInsets.symmetric(vertical: 2),
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: <Widget>[
                                  Row(
                                    children: <Widget>[
                                      Flexible(
                                        child: Text(
                                          active?.displayName ?? '未选择节点',
                                          maxLines: 1,
                                          overflow: TextOverflow.ellipsis,
                                          style: KansoTypography.bodyPrimary(
                                            t.textPrimary,
                                          ).copyWith(
                                            fontSize: 15,
                                            fontWeight: FontWeight.w700,
                                          ),
                                        ),
                                      ),
                                      if (state.nodes.length > 1) ...<Widget>[
                                        const SizedBox(width: 4),
                                        Icon(
                                          Icons.unfold_more_rounded,
                                          size: 15,
                                          color: t.textTertiary,
                                        ),
                                      ],
                                    ],
                                  ),
                                  const SizedBox(height: 6),
                                  Wrap(
                                    spacing: 6,
                                    runSpacing: 4,
                                    children: <Widget>[
                                      if (active != null)
                                        KansoQualityBadge(
                                          rttMs: active.rttMs,
                                          isError: active.isError,
                                          solid: true,
                                        ),
                                      if (active?.rttMs != null &&
                                          !(active?.isError ?? false))
                                        KansoRuleChip(
                                          label: '${active!.rttMs} ms',
                                          tone: active.rttMs! <= 260
                                              ? KansoStatusKind.good
                                              : (active.rttMs! <= 500
                                                  ? KansoStatusKind.warn
                                                  : KansoStatusKind.error),
                                        )
                                      else
                                        KansoRuleChip(
                                          label: isRunning
                                              ? '端口 ${state.settings.localMixedPort}'
                                              : '点击右侧开关启动',
                                        ),
                                    ],
                                  ),
                                ],
                              ),
                            ),
                          ),
                        ),
                        const SizedBox(width: 12),
                        KansoPowerSwitch(
                          size: 50,
                          state: state.connectionState,
                          onToggle: notifier.toggleConnection,
                          motionTier: state.settings.motionTier,
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(height: 10),

                  // Run mode segmented pill
                  KansoSegmentedPill<KansoRunMode>(
                    height: 34,
                    items: const <KansoSegmentItem<KansoRunMode>>[
                      KansoSegmentItem(value: KansoRunMode.rule, label: '分流'),
                      KansoSegmentItem(
                        value: KansoRunMode.global,
                        label: '全局',
                      ),
                      KansoSegmentItem(
                        value: KansoRunMode.direct,
                        label: '直连',
                      ),
                    ],
                    selected: state.runMode,
                    onChanged: notifier.setRunMode,
                    motionTier: state.settings.motionTier,
                  ),
                  const SizedBox(height: 10),

                  // 2-column live telemetry tiles
                  Row(
                    children: <Widget>[
                      Expanded(
                        child: KansoSolidCard(
                          padding: const EdgeInsets.all(12),
                          borderRadius: KansoRadii.inner,
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: <Widget>[
                              Text(
                                '实时速率',
                                style: KansoTypography.bodySecondary(
                                  t.textTertiary,
                                ).copyWith(fontSize: 11),
                              ),
                              const SizedBox(height: 6),
                              Row(
                                children: <Widget>[
                                  Text(
                                    '↓ ',
                                    style: KansoTypography.codeMono(
                                      t.chartDownload,
                                    ).copyWith(fontSize: 12),
                                  ),
                                  Expanded(
                                    child: Text(
                                      formatKansoRate(state.downBps),
                                      maxLines: 1,
                                      overflow: TextOverflow.ellipsis,
                                      style: KansoTypography.codeMono(
                                        t.textPrimary,
                                      ).copyWith(
                                        fontSize: 13,
                                        fontWeight: FontWeight.w700,
                                      ),
                                    ),
                                  ),
                                ],
                              ),
                              const SizedBox(height: 3),
                              Row(
                                children: <Widget>[
                                  Text(
                                    '↑ ',
                                    style: KansoTypography.codeMono(
                                      t.chartUpload,
                                    ).copyWith(fontSize: 11),
                                  ),
                                  Expanded(
                                    child: Text(
                                      formatKansoRate(state.upBps),
                                      maxLines: 1,
                                      overflow: TextOverflow.ellipsis,
                                      style: KansoTypography.codeMono(
                                        t.textSecondary,
                                      ).copyWith(fontSize: 11.5),
                                    ),
                                  ),
                                ],
                              ),
                            ],
                          ),
                        ),
                      ),
                      const SizedBox(width: 10),
                      Expanded(
                        child: KansoSolidCard(
                          padding: const EdgeInsets.all(12),
                          borderRadius: KansoRadii.inner,
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: <Widget>[
                              Text(
                                '今日流量',
                                style: KansoTypography.bodySecondary(
                                  t.textTertiary,
                                ).copyWith(fontSize: 11),
                              ),
                              const SizedBox(height: 6),
                              Text(
                                formatKansoBytes(state.todayTotalBytes),
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: KansoTypography.codeMono(t.textPrimary)
                                    .copyWith(
                                  fontSize: 13,
                                  fontWeight: FontWeight.w700,
                                ),
                              ),
                              const SizedBox(height: 3),
                              Text(
                                '活跃 ${state.activeConns} · 历史 ${state.timelineEvents.length}',
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: KansoTypography.codeMono(t.textTertiary)
                                    .copyWith(fontSize: 11),
                              ),
                            ],
                          ),
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 10),

                  // 2-column quick switches (System Proxy & LAN Proxy)
                  Row(
                    children: <Widget>[
                      Expanded(
                        child: KansoSolidCard(
                          padding: const EdgeInsets.symmetric(
                            horizontal: 12,
                            vertical: 10,
                          ),
                          borderRadius: KansoRadii.inner,
                          child: Row(
                            children: <Widget>[
                              Expanded(
                                child: Text(
                                  '系统代理',
                                  style: KansoTypography.bodySecondary(
                                    t.textPrimary,
                                  ).copyWith(
                                    fontSize: 12.5,
                                    fontWeight: FontWeight.w500,
                                  ),
                                ),
                              ),
                              KansoToggleSwitch(
                                value: state.systemProxyEnabled,
                                onChanged: (v) async {
                                  final err =
                                      await notifier.toggleSystemProxy(v);
                                  if (err != null && context.mounted) {
                                    KansoToast.show(
                                      context,
                                      message: err,
                                      tone: KansoStatusKind.error,
                                    );
                                  }
                                },
                              ),
                            ],
                          ),
                        ),
                      ),
                      const SizedBox(width: 10),
                      Expanded(
                        child: KansoSolidCard(
                          padding: const EdgeInsets.symmetric(
                            horizontal: 12,
                            vertical: 10,
                          ),
                          borderRadius: KansoRadii.inner,
                          child: Row(
                            children: <Widget>[
                              Expanded(
                                child: Text(
                                  '局域网',
                                  style: KansoTypography.bodySecondary(
                                    t.textPrimary,
                                  ).copyWith(
                                    fontSize: 12.5,
                                    fontWeight: FontWeight.w500,
                                  ),
                                ),
                              ),
                              KansoToggleSwitch(
                                value: state.settings.allowLan,
                                onChanged: notifier.toggleLanProxy,
                              ),
                            ],
                          ),
                        ),
                      ),
                    ],
                  ),
                  const Spacer(),

                  // Bottom quick actions
                  Row(
                    children: <Widget>[
                      Expanded(
                        child: KansoActionButton(
                          label: '复制终端代理',
                          icon: Icons.terminal_rounded,
                          onPressed: () {
                            final port = state.settings.localMixedPort;
                            final envCmd = (!kIsWeb && Platform.isWindows)
                                ? '\$env:HTTPS_PROXY="http://127.0.0.1:$port"; '
                                    '\$env:HTTP_PROXY="http://127.0.0.1:$port"'
                                : 'export HTTPS_PROXY=http://127.0.0.1:$port '
                                    'HTTP_PROXY=http://127.0.0.1:$port';
                            Clipboard.setData(ClipboardData(text: envCmd));
                            KansoToast.show(
                              context,
                              message: '已复制终端代理变量',
                              tone: KansoStatusKind.good,
                            );
                          },
                        ),
                      ),
                      const SizedBox(width: 8),
                      KansoActionButton(
                        label: _probing ? '测速中' : '测延迟',
                        icon: Icons.network_ping_rounded,
                        loading: _probing,
                        onPressed:
                            active == null ? null : () => _probeActive(active),
                      ),
                    ],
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
