// ignore: unused_import
import 'package:intl/intl.dart' as intl;

import 'kanso_localizations.dart';

// ignore_for_file: type=lint

/// The translations for Chinese (`zh`).
class KansoLocalizationsZh extends KansoLocalizations {
  KansoLocalizationsZh([String locale = 'zh']) : super(locale);

  @override
  String get appName => 'Kanso';

  @override
  String get poweredBy => 'powered by Xo';

  @override
  String get navOverview => '总览';

  @override
  String get navNodes => '节点';

  @override
  String get navInsights => '洞察';

  @override
  String get navExtensions => '扩展';

  @override
  String get navSettings => '设置';

  @override
  String get modeRule => '分流';

  @override
  String get modeGlobal => '全局';

  @override
  String get modeDirect => '直连';

  @override
  String get presetBypassCn => '绕过大陆';

  @override
  String get presetAllowlist => '仅限名单';

  @override
  String get presetUpstream => '订阅原样';

  @override
  String get presetPurifyOnly => '仅净化';

  @override
  String get transportBalanced => '均衡';

  @override
  String get transportFast => '高速';

  @override
  String get transportStealth => '隐蔽';

  @override
  String get actionProxy => '代理';

  @override
  String get actionDirect => '直连';

  @override
  String get actionReject => '拦截';

  @override
  String get statusDisconnected => '未连接';

  @override
  String get statusConnecting => '连接中';

  @override
  String get statusConnected => '已连接';

  @override
  String get statusError => '连接异常';

  @override
  String get effectReload => '热重载';

  @override
  String get effectReconnect => '需重连';

  @override
  String get tabTimeline => '时间线';

  @override
  String get tabRanking => '流量排行';

  @override
  String get tabSimulator => '规则模拟';

  @override
  String get tabMitm => 'MITM 模块';

  @override
  String get tabOverrides => '覆写规则';

  @override
  String get tabDiagnostics => '诊断实验室';

  @override
  String get windowDay => '日';

  @override
  String get windowWeek => '周';

  @override
  String get windowMonth => '月';

  @override
  String get trayInjectProxy => '注入终端代理变量';

  @override
  String get trayShowWindow => '打开主窗口';

  @override
  String get trayQuit => '退出 Kanso';
}
