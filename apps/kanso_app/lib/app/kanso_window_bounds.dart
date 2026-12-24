import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:flutter/widgets.dart';
import 'package:path_provider/path_provider.dart';
import 'package:window_manager/window_manager.dart';

/// Persists and restores desktop window bounds (size + position + maximized)
/// inside `<appSupportDir>/private_db/window_state.json`.
class KansoWindowBoundsStore {
  KansoWindowBoundsStore._();

  static const double _minWidth = 760;
  static const double _minHeight = 520;

  static Future<File?> _resolveFile() async {
    if (kIsWeb || !Platform.isWindows) return null;
    try {
      final base = await getApplicationSupportDirectory();
      final dir = Directory('${base.path}${Platform.pathSeparator}private_db');
      await dir.create(recursive: true);
      return File('${dir.path}${Platform.pathSeparator}window_state.json');
    } catch (_) {
      return null;
    }
  }

  /// Restore previously saved window size/position if valid.
  static Future<void> restore() async {
    final file = await _resolveFile();
    if (file == null) return;
    try {
      if (!await file.exists()) return;
      final raw = await file.readAsString();
      final decoded = jsonDecode(raw);
      if (decoded is! Map) return;
      final w = WindowManager.instance.getCurrent();
      if (w == null) return;

      final width = (decoded['width'] as num?)?.toDouble();
      final height = (decoded['height'] as num?)?.toDouble();
      final x = (decoded['x'] as num?)?.toDouble();
      final y = (decoded['y'] as num?)?.toDouble();
      final maximized = decoded['maximized'] == true;

      if (width != null &&
          height != null &&
          width >= _minWidth &&
          height >= _minHeight &&
          width <= 7680 &&
          height <= 4320) {
        final safeX = (x != null && x > -2000 && x < 7680) ? x : null;
        final safeY = (y != null && y > -2000 && y < 4320) ? y : null;
        if (safeX != null && safeY != null) {
          w.bounds = Rect.fromLTWH(safeX, safeY, width, height).toNative();
        } else {
          w.bounds = Rect.fromLTWH(
            w.position.x,
            w.position.y,
            width,
            height,
          ).toNative();
        }
      }
      if (maximized) {
        w.maximize();
      }
    } catch (_) {
      // Ignore corrupt or unsupported window state gracefully.
    }
  }

  /// Save current window bounds (size, position, maximized state).
  static Future<void> saveCurrent() async {
    final file = await _resolveFile();
    if (file == null) return;
    try {
      final w = WindowManager.instance.getCurrent();
      if (w == null) return;
      final maximized = w.isMaximized;
      // Preserve last unmaximized geometry when maximized.
      final bounds = w.bounds;
      if (!maximized &&
          (bounds.width < _minWidth || bounds.height < _minHeight)) {
        return;
      }
      final map = <String, Object?>{
        'maximized': maximized,
        if (!maximized) 'width': bounds.width,
        if (!maximized) 'height': bounds.height,
        if (!maximized) 'x': bounds.x,
        if (!maximized) 'y': bounds.y,
      };
      if (maximized && await file.exists()) {
        try {
          final prev = jsonDecode(await file.readAsString());
          if (prev is Map) {
            map['width'] = prev['width'];
            map['height'] = prev['height'];
            map['x'] = prev['x'];
            map['y'] = prev['y'];
          }
        } catch (_) {}
      }
      final tmp = File('${file.path}.tmp');
      await tmp.writeAsString(jsonEncode(map), flush: true);
      try {
        await tmp.rename(file.path);
      } on FileSystemException {
        if (await file.exists()) await file.delete();
        await tmp.rename(file.path);
      }
    } catch (_) {
      // Keep UI responsive on transient disk errors.
    }
  }
}
