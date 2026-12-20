import 'dart:io' show Platform;
import 'dart:math' as math;

import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../design/kanso_design.dart';
import '../state/kanso_models.dart';
import '../state/kanso_providers.dart';

/// Saved window geometry before switching into the single-window `320×280`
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

/// Compact `320×280` Windows tray quick-popover surface (`/tray-popover`).
class KansoTrayPopoverView extends ConsumerWidget {
  const KansoTrayPopoverView({
    super.key,
    required this.onExpandMainWindow,
    required this.onQuit,
  });

  final VoidCallback onExpandMainWindow;
  final VoidCallback onQuit;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final t = context.kanso;
    final state = ref.watch(kansoAppProvider);
    final notifier = ref.read(kansoAppProvider.notifier);

    return Scaffold(
      backgroundColor: t.surface,
      body: SafeArea(
        child: Padding(
          padding: const EdgeInsets.all(KansoSpacing.s12),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              Row(
                children: <Widget>[
                  KansoPowerSwitch(
                    size: 40,
                    state: state.connectionState,
                    onToggle: notifier.toggleConnection,
                    motionTier: state.settings.motionTier,
                  ),
                  const SizedBox(width: KansoSpacing.s12),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: <Widget>[
                        Text(
                          'Kanso',
                          style: KansoTypography.titleSection(t.textPrimary),
                        ),
                        Text(
                          state.activeNodeName ?? '未选择节点',
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: KansoTypography.bodySecondary(t.textSecondary),
                        ),
                      ],
                    ),
                  ),
                  IconButton(
                    iconSize: 18,
                    tooltip: '打开主窗口',
                    onPressed: onExpandMainWindow,
                    icon: Icon(Icons.open_in_full_rounded, color: t.textSecondary),
                  ),
                ],
              ),
              const SizedBox(height: KansoSpacing.s12),
              KansoSegmentedPill<KansoRunMode>(
                height: 32,
                items: const <KansoSegmentItem<KansoRunMode>>[
                  KansoSegmentItem(value: KansoRunMode.rule, label: '分流'),
                  KansoSegmentItem(value: KansoRunMode.global, label: '全局'),
                  KansoSegmentItem(value: KansoRunMode.direct, label: '直连'),
                ],
                selected: state.runMode,
                onChanged: notifier.setRunMode,
                motionTier: state.settings.motionTier,
              ),
              const SizedBox(height: KansoSpacing.s12),
              KansoSolidCard(
                subtle: true,
                padding: const EdgeInsets.symmetric(
                  horizontal: KansoSpacing.s12,
                  vertical: KansoSpacing.s8,
                ),
                borderRadius: KansoRadii.inner,
                child: Row(
                  children: <Widget>[
                    Text(
                      '今日 ${formatKansoBytes(state.todayTotalBytes)}',
                      style: KansoTypography.metricInline(t.textPrimary),
                    ),
                    const Spacer(),
                    Text(
                      '↓ ${formatKansoRate(state.downBps)}',
                      style: KansoTypography.metricInline(t.chartDownload),
                    ),
                  ],
                ),
              ),
              const Spacer(),
              Row(
                children: <Widget>[
                  Expanded(
                    child: OutlinedButton.icon(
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
                      icon: const Icon(Icons.terminal_rounded, size: 15),
                      label: const Text('注入终端代理变量', maxLines: 1, overflow: TextOverflow.ellipsis),
                    ),
                  ),
                  const SizedBox(width: 6),
                  IconButton(
                    iconSize: 18,
                    tooltip: '退出 Kanso',
                    onPressed: onQuit,
                    icon: Icon(Icons.exit_to_app_rounded, color: t.textSecondary),
                  ),
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }
}
