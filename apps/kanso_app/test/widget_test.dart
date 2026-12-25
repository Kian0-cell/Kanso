import 'dart:io';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:kanso_app/app/kanso_app.dart';
import 'package:kanso_app/design/kanso_design.dart';
import 'package:kanso_app/tray/kanso_tray_controller.dart';
import 'package:material_ui/material_ui.dart';

void main() {
  test('features/ adheres to zero hardcoded Color, zero raw BackdropFilter, zero deprecated imports', () {
    final featuresDir = Directory('lib/features');
    expect(featuresDir.existsSync(), isTrue);

    final files = featuresDir
        .listSync(recursive: true)
        .whereType<File>()
        .where((f) => f.path.endsWith('.dart'));
    for (final file in files) {
      final content = file.readAsStringSync();
      expect(
        content.contains('Color(0x'),
        isFalse,
        reason: 'Hardcoded Color(0x...) forbidden in ${file.path}',
      );
      expect(
        content.contains('BackdropFilter('),
        isFalse,
        reason: 'Raw BackdropFilter forbidden in ${file.path}',
      );
      expect(
        content.contains('package:flutter/material.dart'),
        isFalse,
        reason: 'Deprecated flutter/material.dart forbidden in ${file.path}',
      );
      expect(
        content.contains('package:flutter/cupertino.dart'),
        isFalse,
        reason: 'Deprecated flutter/cupertino.dart forbidden in ${file.path}',
      );
      expect(
        content.contains('package:flutter_localizations/flutter_localizations.dart'),
        isFalse,
        reason: 'Deprecated flutter_localizations forbidden in ${file.path}',
      );
    }
  });

  test('tray geometry enforces 200ms blur debounce and multi-monitor clamping', () {
    final base = DateTime(2026, 12, 20, 12, 0, 0);
    expect(
      KansoTrayGeometry.shouldSuppressReopen(
        lastBlurHideAt: base,
        now: base.add(const Duration(milliseconds: 120)),
      ),
      isTrue,
    );
    expect(
      KansoTrayGeometry.shouldSuppressReopen(
        lastBlurHideAt: base,
        now: base.add(const Duration(milliseconds: 250)),
      ),
      isFalse,
    );

    const secondaryMonitor = Rect.fromLTWH(-1920, 0, 1920, 1040);
    final clamped = KansoTrayGeometry.clampPopoverRect(
      anchor: const Offset(-1915, 1038),
      workArea: secondaryMonitor,
    );
    expect(clamped.left, greaterThanOrEqualTo(secondaryMonitor.left + 8));
    expect(clamped.bottom, lessThanOrEqualTo(secondaryMonitor.bottom - 8));
    expect(clamped.width, 320);
    expect(clamped.height, 280);
  });

  test('concentric radius formula clamps cleanly', () {
    expect(KansoRadii.concentricInner(20, 8), 12);
    expect(KansoRadii.concentricInner(8, 12), 0);
  });

  testWidgets('non-integer DPI pixel snapping works for 124%, 125%, 150%', (tester) async {
    for (final dpr in <double>[1.24, 1.25, 1.5]) {
      late double snapped;
      await tester.pumpWidget(
        MediaQuery(
          data: MediaQueryData(devicePixelRatio: dpr),
          child: Directionality(
            textDirection: TextDirection.ltr,
            child: Builder(
              builder: (context) {
                snapped = KansoRadii.snapToPixel(context, 1.0);
                return const SizedBox.shrink();
              },
            ),
          ),
        ),
      );
      final physical = snapped * dpr;
      expect((physical - physical.roundToDouble()).abs(), lessThan(1e-6));
    }
  });

  testWidgets('KansoSegmentedPill handles long Chinese labels without overflow', (tester) async {
    var selected = 'bypass';
    await tester.pumpWidget(
      MaterialApp(
        theme: KansoTheme.light(),
        home: Scaffold(
          body: SizedBox(
            width: 340,
            child: KansoSegmentedPill<String>(
              items: const <KansoSegmentItem<String>>[
                KansoSegmentItem(value: 'bypass', label: '绕过大陆'),
                KansoSegmentItem(value: 'allow', label: '仅限名单'),
                KansoSegmentItem(value: 'purify', label: '仅净化模式'),
              ],
              selected: selected,
              onChanged: (v) => selected = v,
            ),
          ),
        ),
      ),
    );
    await tester.tap(find.text('仅限名单'));
    await tester.pump();
    expect(selected, 'allow');
    expect(tester.takeException(), isNull);
  });

  testWidgets('KansoRootApp renders desktop shell with honest empty states', (tester) async {
    tester.view.physicalSize = const Size(1280, 800);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(() {
      tester.view.resetPhysicalSize();
      tester.view.resetDevicePixelRatio();
    });

    await tester.pumpWidget(
      const ProviderScope(
        child: KansoRootApp(),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.byTooltip('Kanso · 展开侧栏'), findsOneWidget);
    expect(find.text('总览'), findsWidgets);
    expect(find.text('未运行'), findsOneWidget);
    expect(find.text('分流'), findsOneWidget);
    expect(find.text('全局'), findsOneWidget);
    expect(find.text('直连'), findsOneWidget);
    expect(find.text('上传'), findsWidgets);
    expect(find.text('下载'), findsWidgets);
    expect(find.text('系统代理'), findsOneWidget);
    expect(find.text('虚拟网卡'), findsOneWidget);
    expect(find.text('内网 IP'), findsOneWidget);
    expect(find.text('服务状态'), findsOneWidget);
    expect(find.text('内存信息'), findsOneWidget);
    expect(find.text('策略组'), findsOneWidget);
    expect(find.text('—'), findsWidgets);

    // Navigate to Extensions → MITM and verify unlocked Phase 7 module controls.
    await tester.tap(find.byTooltip('扩展'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('MITM 模块'));
    await tester.pumpAndSettle();
    expect(find.text('Xo Root CA'), findsOneWidget);
    expect(find.text('管理'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('KansoRootApp renders mobile floating glass bar cleanly', (tester) async {
    tester.view.physicalSize = const Size(780, 1688);
    tester.view.devicePixelRatio = 2.0;
    addTearDown(() {
      tester.view.resetPhysicalSize();
      tester.view.resetDevicePixelRatio();
    });

    await tester.pumpWidget(
      const ProviderScope(
        child: KansoRootApp(),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.byType(KansoGlassBar), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('KansoMotion honors disableAnimationsOf', (tester) async {
    late Duration eff;
    await tester.pumpWidget(
      MediaQuery(
        data: const MediaQueryData(disableAnimations: true),
        child: Directionality(
          textDirection: TextDirection.ltr,
          child: Builder(
            builder: (context) {
              eff = KansoMotion.effectiveDuration(
                context,
                KansoMotion.durationTab,
              );
              return const SizedBox.shrink();
            },
          ),
        ),
      ),
    );
    expect(eff, Duration.zero);
  });
}
