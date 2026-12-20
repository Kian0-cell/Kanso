// ignore: unused_import
import 'package:intl/intl.dart' as intl;

import 'kanso_localizations.dart';

// ignore_for_file: type=lint

/// The translations for English (`en`).
class KansoLocalizationsEn extends KansoLocalizations {
  KansoLocalizationsEn([String locale = 'en']) : super(locale);

  @override
  String get appName => 'Kanso';

  @override
  String get poweredBy => 'powered by Xo';

  @override
  String get navOverview => 'Overview';

  @override
  String get navNodes => 'Nodes';

  @override
  String get navInsights => 'Insights';

  @override
  String get navExtensions => 'Extensions';

  @override
  String get navSettings => 'Settings';

  @override
  String get modeRule => 'Rule';

  @override
  String get modeGlobal => 'Global';

  @override
  String get modeDirect => 'Direct';

  @override
  String get presetBypassCn => 'Bypass CN';

  @override
  String get presetAllowlist => 'Allowlist';

  @override
  String get presetUpstream => 'Upstream';

  @override
  String get presetPurifyOnly => 'Purify Only';

  @override
  String get transportBalanced => 'Balanced';

  @override
  String get transportFast => 'Fast';

  @override
  String get transportStealth => 'Stealth';

  @override
  String get actionProxy => 'PROXY';

  @override
  String get actionDirect => 'DIRECT';

  @override
  String get actionReject => 'REJECT';

  @override
  String get statusDisconnected => 'Disconnected';

  @override
  String get statusConnecting => 'Connecting';

  @override
  String get statusConnected => 'Connected';

  @override
  String get statusError => 'Error';

  @override
  String get effectReload => 'Hot Reload';

  @override
  String get effectReconnect => 'Reconnect';

  @override
  String get tabTimeline => 'Timeline';

  @override
  String get tabRanking => 'Traffic';

  @override
  String get tabSimulator => 'Simulator';

  @override
  String get tabMitm => 'MITM';

  @override
  String get tabOverrides => 'Overrides';

  @override
  String get tabDiagnostics => 'Diagnostics';

  @override
  String get windowDay => 'Day';

  @override
  String get windowWeek => 'Week';

  @override
  String get windowMonth => 'Month';

  @override
  String get trayInjectProxy => 'Copy terminal proxy env';

  @override
  String get trayShowWindow => 'Open Kanso';

  @override
  String get trayQuit => 'Quit Kanso';
}
