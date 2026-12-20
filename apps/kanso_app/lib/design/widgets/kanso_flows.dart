import 'package:material_ui/material_ui.dart';

import '../kanso_colors.dart';
import '../kanso_spacing.dart';
import '../kanso_typography.dart';
import 'kanso_indicators.dart';
import 'kanso_settings_widgets.dart';
import 'kanso_solid_card.dart';

/// Three-step `Xo Root CA` wizard sheet (honestly reports Phase 7 backend status
/// without inventing fake CA fingerprints).
class KansoCaWizardSheet extends StatelessWidget {
  const KansoCaWizardSheet({
    super.key,
    required this.backendAvailable,
    this.phaseHint = 'Phase 7',
  });

  final bool backendAvailable;
  final String phaseHint;

  static Future<void> show(
    BuildContext context, {
    required bool backendAvailable,
    String phaseHint = 'Phase 7',
  }) {
    return KansoInsetSheet.show<void>(
      context,
      title: 'Xo Root CA 安装向导',
      child: KansoCaWizardSheet(
        backendAvailable: backendAvailable,
        phaseHint: phaseHint,
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final steps = const <(String, String)>[
      ('1. 生成本地根证书', '由 Xo 内核在设备本地生成独占 Root CA，私钥永不离机。'),
      ('2. 安装系统描述文件 / 存储', 'iOS 通过系统设置安装；Windows 写入受控证书存储。'),
      ('3. 启用完全信任', '仅对 [MITM] hostname 白名单域名解密，默认绕过 Pinning 应用。'),
    ];
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Row(
          children: <Widget>[
            KansoRuleChip(
              label: backendAvailable ? '就绪' : '待接入 · $phaseHint',
              tone: backendAvailable
                  ? KansoStatusKind.good
                  : KansoStatusKind.warn,
            ),
            const SizedBox(width: KansoSpacing.s8),
            Expanded(
              child: Text(
                backendAvailable ? 'CA 指纹：—' : 'xo-mitm 与 rcgen CA 签发将在 $phaseHint 接入',
                style: KansoTypography.bodySecondary(t.textSecondary),
              ),
            ),
          ],
        ),
        const SizedBox(height: KansoSpacing.s16),
        for (final (title, desc) in steps) ...<Widget>[
          KansoSolidCard(
            subtle: true,
            padding: const EdgeInsets.all(KansoSpacing.s12),
            borderRadius: KansoRadii.inner,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(title, style: KansoTypography.bodyPrimary(t.textPrimary)),
                const SizedBox(height: 2),
                Text(desc, style: KansoTypography.bodySecondary(t.textSecondary)),
              ],
            ),
          ),
          const SizedBox(height: KansoSpacing.s8),
        ],
        const SizedBox(height: KansoSpacing.s8),
        FilledButton(
          onPressed: backendAvailable ? () => Navigator.of(context).pop() : null,
          child: Text(backendAvailable ? '开始生成 Xo Root CA' : '等待 $phaseHint 启用'),
        ),
      ],
    );
  }
}

/// First-run onboarding flow capped at 3 screens (ARCHITECTURE.md §10.5).
class KansoOnboardingFlow extends StatefulWidget {
  const KansoOnboardingFlow({
    super.key,
    required this.onComplete,
    this.onImportSubscription,
  });

  final VoidCallback onComplete;
  final VoidCallback? onImportSubscription;

  @override
  State<KansoOnboardingFlow> createState() => _KansoOnboardingFlowState();
}

class _KansoOnboardingFlowState extends State<KansoOnboardingFlow> {
  int _step = 0;

  @override
  Widget build(BuildContext context) {
    final t = context.kanso;
    final pages = <(IconData, String, String)>[
      (
        Icons.verified_user_outlined,
        '欢迎使用 Kanso',
        'Kanso · powered by Xo 纯 Rust 内核。本地配置、元数据与统计默认仅留存在您的私有沙盒目录中。',
      ),
      (
        Icons.file_download_outlined,
        '导入配置或节点',
        '支持 Clash/Mihomo YAML、VLESS / SS / Trojan / Hysteria2 URI 与 Base64 订阅，导入前自动脱敏校验。',
      ),
      (
        Icons.tune_rounded,
        '确认默认策略',
        '默认启用「分流 · 绕过大陆」与「均衡」传输档位。可随时在扩展页或设置页切换。',
      ),
    ];
    final (icon, title, body) = pages[_step];

    return Scaffold(
      backgroundColor: t.canvas,
      body: SafeArea(
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 460),
            child: Padding(
              padding: const EdgeInsets.all(KansoSpacing.s24),
              child: KansoSolidCard(
                padding: const EdgeInsets.all(KansoSpacing.s24),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: <Widget>[
                    Container(
                      width: 56,
                      height: 56,
                      decoration: BoxDecoration(
                        color: t.accentSoft,
                        borderRadius: BorderRadius.circular(KansoRadii.inner),
                      ),
                      child: Icon(icon, size: 28, color: t.accent),
                    ),
                    const SizedBox(height: KansoSpacing.s16),
                    Text(title, style: KansoTypography.titlePage(t.textPrimary)),
                    const SizedBox(height: KansoSpacing.s8),
                    Text(
                      body,
                      textAlign: TextAlign.center,
                      style: KansoTypography.bodyPrimary(t.textSecondary),
                    ),
                    const SizedBox(height: KansoSpacing.s24),
                    Row(
                      mainAxisAlignment: MainAxisAlignment.center,
                      children: <Widget>[
                        for (var i = 0; i < pages.length; i++)
                          Container(
                            margin: const EdgeInsets.symmetric(horizontal: 4),
                            width: i == _step ? 20 : 6,
                            height: 6,
                            decoration: BoxDecoration(
                              color: i == _step ? t.accent : t.surfaceSubtle,
                              borderRadius:
                                  BorderRadius.circular(KansoRadii.pill),
                            ),
                          ),
                      ],
                    ),
                    const SizedBox(height: KansoSpacing.s24),
                    Row(
                      children: <Widget>[
                        if (_step > 0)
                          TextButton(
                            onPressed: () => setState(() => _step--),
                            child: const Text('上一步'),
                          )
                        else
                          TextButton(
                            onPressed: widget.onComplete,
                            child: const Text('跳过'),
                          ),
                        const Spacer(),
                        if (_step == 1 && widget.onImportSubscription != null)
                          Padding(
                            padding: const EdgeInsets.only(right: 8),
                            child: OutlinedButton(
                              onPressed: widget.onImportSubscription,
                              child: const Text('立即导入'),
                            ),
                          ),
                        FilledButton(
                          onPressed: () {
                            if (_step < pages.length - 1) {
                              setState(() => _step++);
                            } else {
                              widget.onComplete();
                            }
                          },
                          child: Text(_step < pages.length - 1 ? '下一步' : '进入 Kanso'),
                        ),
                      ],
                    ),
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}
