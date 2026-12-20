import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/widgets.dart';
import 'package:material_ui/material_ui.dart' show GlobalMaterialLocalizations;
import 'package:intl/intl.dart' as intl;

import 'kanso_localizations_en.dart';
import 'kanso_localizations_zh.dart';

// ignore_for_file: type=lint

/// Callers can lookup localized strings with an instance of KansoLocalizations
/// returned by `KansoLocalizations.of(context)`.
///
/// Applications need to include `KansoLocalizations.delegate()` in their app's
/// `localizationDelegates` list, and the locales they support in the app's
/// `supportedLocales` list. For example:
///
/// ```dart
/// import 'generated/kanso_localizations.dart';
///
/// return MaterialApp(
///   localizationsDelegates: KansoLocalizations.localizationsDelegates,
///   supportedLocales: KansoLocalizations.supportedLocales,
///   home: MyApplicationHome(),
/// );
/// ```
///
/// ## Update pubspec.yaml
///
/// Please make sure to update your pubspec.yaml to include the following
/// packages:
///
/// ```yaml
/// dependencies:
///   # Internationalization support.
///   flutter_localizations:
///     sdk: flutter
///   intl: any # Use the pinned version from flutter_localizations
///
///   # Rest of dependencies
/// ```
///
/// ## iOS Applications
///
/// iOS applications define key application metadata, including supported
/// locales, in an Info.plist file that is built into the application bundle.
/// To configure the locales supported by your app, you’ll need to edit this
/// file.
///
/// First, open your project’s ios/Runner.xcworkspace Xcode workspace file.
/// Then, in the Project Navigator, open the Info.plist file under the Runner
/// project’s Runner folder.
///
/// Next, select the Information Property List item, select Add Item from the
/// Editor menu, then select Localizations from the pop-up menu.
///
/// Select and expand the newly-created Localizations item then, for each
/// locale your application supports, add a new item and select the locale
/// you wish to add from the pop-up menu in the Value field. This list should
/// be consistent with the languages listed in the KansoLocalizations.supportedLocales
/// property.
abstract class KansoLocalizations {
  KansoLocalizations(String locale)
    : localeName = intl.Intl.canonicalizedLocale(locale.toString());

  final String localeName;

  static KansoLocalizations of(BuildContext context) {
    return Localizations.of<KansoLocalizations>(context, KansoLocalizations)!;
  }

  static const LocalizationsDelegate<KansoLocalizations> delegate =
      _KansoLocalizationsDelegate();

  /// A list of this localizations delegate along with the default localizations
  /// delegates.
  ///
  /// Returns a list of localizations delegates containing this delegate along with
  /// GlobalMaterialLocalizations.delegates.
  ///
  /// Additional delegates can be added by appending to this list in
  /// MaterialApp. This list does not have to be used at all if a custom list
  /// of delegates is preferred or required.
  static const List<LocalizationsDelegate<dynamic>> localizationsDelegates =
      <LocalizationsDelegate<dynamic>>[
        delegate,
        ...GlobalMaterialLocalizations.delegates,
      ];

  /// A list of this localizations delegate's supported locales.
  static const List<Locale> supportedLocales = <Locale>[
    Locale('en'),
    Locale('zh'),
  ];

  /// No description provided for @appName.
  ///
  /// In zh, this message translates to:
  /// **'Kanso'**
  String get appName;

  /// No description provided for @poweredBy.
  ///
  /// In zh, this message translates to:
  /// **'powered by Xo'**
  String get poweredBy;

  /// No description provided for @navOverview.
  ///
  /// In zh, this message translates to:
  /// **'总览'**
  String get navOverview;

  /// No description provided for @navNodes.
  ///
  /// In zh, this message translates to:
  /// **'节点'**
  String get navNodes;

  /// No description provided for @navInsights.
  ///
  /// In zh, this message translates to:
  /// **'洞察'**
  String get navInsights;

  /// No description provided for @navExtensions.
  ///
  /// In zh, this message translates to:
  /// **'扩展'**
  String get navExtensions;

  /// No description provided for @navSettings.
  ///
  /// In zh, this message translates to:
  /// **'设置'**
  String get navSettings;

  /// No description provided for @modeRule.
  ///
  /// In zh, this message translates to:
  /// **'分流'**
  String get modeRule;

  /// No description provided for @modeGlobal.
  ///
  /// In zh, this message translates to:
  /// **'全局'**
  String get modeGlobal;

  /// No description provided for @modeDirect.
  ///
  /// In zh, this message translates to:
  /// **'直连'**
  String get modeDirect;

  /// No description provided for @presetBypassCn.
  ///
  /// In zh, this message translates to:
  /// **'绕过大陆'**
  String get presetBypassCn;

  /// No description provided for @presetAllowlist.
  ///
  /// In zh, this message translates to:
  /// **'仅限名单'**
  String get presetAllowlist;

  /// No description provided for @presetUpstream.
  ///
  /// In zh, this message translates to:
  /// **'订阅原样'**
  String get presetUpstream;

  /// No description provided for @presetPurifyOnly.
  ///
  /// In zh, this message translates to:
  /// **'仅净化'**
  String get presetPurifyOnly;

  /// No description provided for @transportBalanced.
  ///
  /// In zh, this message translates to:
  /// **'均衡'**
  String get transportBalanced;

  /// No description provided for @transportFast.
  ///
  /// In zh, this message translates to:
  /// **'高速'**
  String get transportFast;

  /// No description provided for @transportStealth.
  ///
  /// In zh, this message translates to:
  /// **'隐蔽'**
  String get transportStealth;

  /// No description provided for @actionProxy.
  ///
  /// In zh, this message translates to:
  /// **'代理'**
  String get actionProxy;

  /// No description provided for @actionDirect.
  ///
  /// In zh, this message translates to:
  /// **'直连'**
  String get actionDirect;

  /// No description provided for @actionReject.
  ///
  /// In zh, this message translates to:
  /// **'拦截'**
  String get actionReject;

  /// No description provided for @statusDisconnected.
  ///
  /// In zh, this message translates to:
  /// **'未连接'**
  String get statusDisconnected;

  /// No description provided for @statusConnecting.
  ///
  /// In zh, this message translates to:
  /// **'连接中'**
  String get statusConnecting;

  /// No description provided for @statusConnected.
  ///
  /// In zh, this message translates to:
  /// **'已连接'**
  String get statusConnected;

  /// No description provided for @statusError.
  ///
  /// In zh, this message translates to:
  /// **'连接异常'**
  String get statusError;

  /// No description provided for @effectReload.
  ///
  /// In zh, this message translates to:
  /// **'热重载'**
  String get effectReload;

  /// No description provided for @effectReconnect.
  ///
  /// In zh, this message translates to:
  /// **'需重连'**
  String get effectReconnect;

  /// No description provided for @tabTimeline.
  ///
  /// In zh, this message translates to:
  /// **'时间线'**
  String get tabTimeline;

  /// No description provided for @tabRanking.
  ///
  /// In zh, this message translates to:
  /// **'流量排行'**
  String get tabRanking;

  /// No description provided for @tabSimulator.
  ///
  /// In zh, this message translates to:
  /// **'规则模拟'**
  String get tabSimulator;

  /// No description provided for @tabMitm.
  ///
  /// In zh, this message translates to:
  /// **'MITM 模块'**
  String get tabMitm;

  /// No description provided for @tabOverrides.
  ///
  /// In zh, this message translates to:
  /// **'覆写规则'**
  String get tabOverrides;

  /// No description provided for @tabDiagnostics.
  ///
  /// In zh, this message translates to:
  /// **'诊断实验室'**
  String get tabDiagnostics;

  /// No description provided for @windowDay.
  ///
  /// In zh, this message translates to:
  /// **'日'**
  String get windowDay;

  /// No description provided for @windowWeek.
  ///
  /// In zh, this message translates to:
  /// **'周'**
  String get windowWeek;

  /// No description provided for @windowMonth.
  ///
  /// In zh, this message translates to:
  /// **'月'**
  String get windowMonth;

  /// No description provided for @trayInjectProxy.
  ///
  /// In zh, this message translates to:
  /// **'注入终端代理变量'**
  String get trayInjectProxy;

  /// No description provided for @trayShowWindow.
  ///
  /// In zh, this message translates to:
  /// **'打开主窗口'**
  String get trayShowWindow;

  /// No description provided for @trayQuit.
  ///
  /// In zh, this message translates to:
  /// **'退出 Kanso'**
  String get trayQuit;
}

class _KansoLocalizationsDelegate
    extends LocalizationsDelegate<KansoLocalizations> {
  const _KansoLocalizationsDelegate();

  @override
  Future<KansoLocalizations> load(Locale locale) {
    return SynchronousFuture<KansoLocalizations>(
      lookupKansoLocalizations(locale),
    );
  }

  @override
  bool isSupported(Locale locale) =>
      <String>['en', 'zh'].contains(locale.languageCode);

  @override
  bool shouldReload(_KansoLocalizationsDelegate old) => false;
}

KansoLocalizations lookupKansoLocalizations(Locale locale) {
  // Lookup logic when only language code is specified.
  switch (locale.languageCode) {
    case 'en':
      return KansoLocalizationsEn();
    case 'zh':
      return KansoLocalizationsZh();
  }

  throw FlutterError(
    'KansoLocalizations.delegate failed to load unsupported locale "$locale". This is likely '
    'an issue with the localizations generation tool. Please file an issue '
    'on GitHub with a reproducible sample app and the gen-l10n configuration '
    'that was used.',
  );
}
