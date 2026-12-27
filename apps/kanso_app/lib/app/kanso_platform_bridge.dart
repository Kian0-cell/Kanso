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
  static const MethodChannel _iosVpnChannel =
      MethodChannel('com.kanso.app/vpn');

  /// Triggers the native iOS "Kanso Would Like to Send You Notifications" alert.
  static Future<({bool granted, String? error})>
      requestIosNotificationPermission() async {
    if (kIsWeb || !Platform.isIOS) return (granted: true, error: null);
    try {
      final ok = await _iosVpnChannel
          .invokeMethod<bool>('requestNotificationPermission');
      return (granted: ok ?? false, error: null);
    } on PlatformException catch (e) {
      return (granted: false, error: e.message ?? e.code);
    } on MissingPluginException {
      return (granted: false, error: 'iOS 通知原生通道未就绪');
    }
  }

  /// Displays an immediate native iOS local notification banner.
  static Future<void> showIosNotification({
    required String title,
    required String body,
  }) async {
    if (kIsWeb || !Platform.isIOS) return;
    try {
      await _iosVpnChannel.invokeMethod<bool>(
        'showLocalNotification',
        <String, dynamic>{'title': title, 'body': body},
      );
    } catch (_) {}
  }

  /// Triggers the native iOS "Allow Kanso to Add VPN Configurations" system prompt.
  /// Returns `(granted, errorMessage)`. On non-iOS platforms, returns `(true, null)`.
  static Future<({bool granted, String? error})> requestIosVpnPermission() async {
    if (kIsWeb || !Platform.isIOS) return (granted: true, error: null);
    try {
      final ok = await _iosVpnChannel.invokeMethod<bool>('requestVpnPermission');
      return (granted: ok ?? false, error: null);
    } on PlatformException catch (e) {
      return (granted: false, error: e.message ?? e.code);
    } on MissingPluginException {
      return (granted: false, error: 'iOS VPN 原生通道未就绪');
    }
  }

  /// Starts the iOS `NEPacketTunnelProvider` VPN tunnel (requesting permission if needed).
  static Future<({bool ok, String? error})> startIosVpnTunnel({
    required String sharedDir,
    String nodeJson = '',
    String manifestPath = '',
    int runMode = 0,
    int mtu = 1400,
    bool enableIpv6 = true,
    bool includeAllNetworks = false,
  }) async {
    if (kIsWeb || !Platform.isIOS) return (ok: true, error: null);
    try {
      final res = await _iosVpnChannel.invokeMethod<bool>(
        'startVpnTunnel',
        <String, dynamic>{
          'sharedDir': sharedDir,
          'nodeJson': nodeJson,
          'manifestPath': manifestPath,
          'runMode': runMode,
          'mtu': mtu,
          'enableIpv6': enableIpv6,
          'includeAllNetworks': includeAllNetworks,
        },
      );
      return (ok: res ?? false, error: null);
    } on PlatformException catch (e) {
      return (ok: false, error: e.message ?? e.code);
    } on MissingPluginException {
      return (ok: false, error: 'iOS VPN 原生通道未就绪');
    }
  }

  /// Stops the active iOS VPN tunnel if running.
  static Future<void> stopIosVpnTunnel() async {
    if (kIsWeb || !Platform.isIOS) return;
    try {
      await _iosVpnChannel.invokeMethod<bool>('stopVpnTunnel');
    } catch (_) {}
  }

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
