import 'dart:io' show Platform;

import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:flutter/services.dart';
import 'package:flutter_acrylic/flutter_acrylic.dart';

/// Platform bridge encapsulating iOS `UIAccessibility.isReduceTransparencyEnabled`
/// MethodChannel and Windows 11 Mica/Tabbed acrylic backdrop.
class KansoPlatformBridge {
  KansoPlatformBridge._();

  static const MethodChannel _iosA11yChannel =
      MethodChannel('com.kanso.app/accessibility');

  /// Reads iOS `UIAccessibility.isReduceTransparencyEnabled`; returns `false` on
  /// other platforms or if the native handler is not yet registered.
  static Future<bool> queryReduceTransparency() async {
    if (kIsWeb || !Platform.isIOS) return false;
    try {
      final res =
          await _iosA11yChannel.invokeMethod<bool>('isReduceTransparencyEnabled');
      return res ?? false;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    }
  }

  /// Applies subtle Windows 11 Mica/Tabbed backdrop without blocking startup.
  static Future<void> applyDesktopBackdrop({required bool isDark}) async {
    if (kIsWeb || !Platform.isWindows) return;
    try {
      await Window.initialize();
      await Window.setEffect(
        effect: WindowEffect.mica,
        dark: isDark,
      );
    } catch (_) {
      // Gracefully fall back to solid canvas on unsupported Windows builds.
    }
  }
}
