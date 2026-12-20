import 'dart:io' show Platform;

import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:flutter/services.dart';

/// Platform-aware haptic feedback (silent on Windows, respectful of toggle on iOS).
class KansoHaptics {
  KansoHaptics._();

  static bool enabled = true;

  static bool get _supported => !kIsWeb && (Platform.isIOS || Platform.isMacOS);

  static void selection() {
    if (!_supported || !enabled) return;
    HapticFeedback.selectionClick();
  }

  static void light() {
    if (!_supported || !enabled) return;
    HapticFeedback.lightImpact();
  }

  static void medium() {
    if (!_supported || !enabled) return;
    HapticFeedback.mediumImpact();
  }

  static void success() {
    if (!_supported || !enabled) return;
    HapticFeedback.lightImpact();
  }

  static void warning() {
    if (!_supported || !enabled) return;
    HapticFeedback.mediumImpact();
  }
}
