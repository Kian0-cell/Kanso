import React, { useState } from 'react';
import { AnimatePresence, motion } from 'motion/react';
import {
  Apple,
  ArrowDownToLine,
  ExternalLink,
  Laptop,
  Scale,
  ShieldCheck,
  TerminalSquare,
} from 'lucide-react';
import type { ReleaseInfo } from '../hooks/useGitHubRelease';
import { ShaderPulsingFrame } from './primitives/ShaderBackdrop';
import {
  BenchoCopyButton,
  KineticRollText,
  MOTION_EASE,
  MagneticButton,
  RevealSection,
  SPRING_SNAPPY,
  SpotlightCard,
  TiltCard,
} from './primitives/MotionPrimitives';

type PlatformFilter = 'all' | 'windows' | 'ios';

const BUILD_COMMANDS = [
  {
    title: 'Rust 内核检查与单元测试 (Rust >= 1.96)',
    cmd: 'cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace',
  },
  {
    title: 'iOS 低内存配置验证 (ios-low-mem)',
    cmd: 'cargo check --workspace --features ios-low-mem',
  },
  {
    title: 'Windows Flutter 客户端构建 (Flutter 3.50.3)',
    cmd: 'cd apps/kanso_app && flutter pub get && flutter build windows --release',
  },
];

export const DownloadView: React.FC<{
  release: ReleaseInfo;
  theme: 'dark' | 'light';
  onToast?: (text: string, tone?: 'good' | 'accent') => void;
}> = ({ release, theme, onToast }) => {
  const [filter, setFilter] = useState<PlatformFilter>('all');

  const showWin = filter === 'all' || filter === 'windows';
  const showIos = filter === 'all' || filter === 'ios';

  return (
    <div className="space-y-14 pb-16">
      {/* Header + Platform Filter */}
      <motion.section
        initial={{ opacity: 0, y: 16 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.45, ease: MOTION_EASE }}
        className="text-center max-w-2xl mx-auto space-y-4"
      >
        <span className="mono text-[11px] font-semibold tracking-[0.18em] text-[var(--good)] uppercase">
          VERIFIED GITHUB ACTIONS RELEASES · {release.version}
        </span>
        <h1 className="text-3xl sm:text-5xl font-bold tracking-[-0.035em]">获取 Kanso</h1>
        <p className="text-sm sm:text-base text-[var(--text-2)]">
          所有二进制产物均由公开 GitHub Actions 流水线从源码直接编译并附带 <code>.sha256</code> 校验文件，应用内更新自动验证完整性。
        </p>

        {/* Platform Switcher with layoutId */}
        <div className="inline-flex p-1 rounded-2xl kanso-glass mt-2">
          {(
            [
              { id: 'all', label: '全平台' },
              { id: 'windows', label: 'Windows x64' },
              { id: 'ios', label: 'iOS arm64' },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setFilter(tab.id)}
              className={`relative px-4 py-1.5 rounded-xl text-xs font-semibold cursor-pointer border-0 bg-transparent transition-colors ${
                filter === tab.id ? 'text-white' : 'text-[var(--text-2)] hover:text-[var(--text)]'
              }`}
            >
              {filter === tab.id && (
                <motion.span
                  layoutId="dl-platform-tab"
                  transition={SPRING_SNAPPY}
                  className="absolute inset-0 rounded-xl bg-[var(--accent)]"
                />
              )}
              <span className="relative z-10">{tab.label}</span>
            </button>
          ))}
        </div>
      </motion.section>

      {/* Download Cards Grid (Paper PulsingBorder + 3D TiltCard + KineticRollText) */}
      <div className={`grid gap-6 ${filter === 'all' ? 'grid-cols-1 md:grid-cols-2' : 'grid-cols-1 max-w-xl mx-auto'}`}>
        <AnimatePresence mode="popLayout">
          {showWin && (
            <motion.div
              key="win-card"
              layout
              initial={{ opacity: 0, scale: 0.96, y: 16 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              exit={{ opacity: 0, scale: 0.95, y: 12 }}
              transition={{ duration: 0.35, ease: MOTION_EASE }}
            >
              <TiltCard>
                <ShaderPulsingFrame theme={theme} colors={['#7480ff', '#34d399', '#38bdf8']} className="h-full">
                  <div className="kanso-glass rounded-[22px] p-7 h-full flex flex-col justify-between gap-6 bg-[var(--surface-solid)]/90">
                    <div className="space-y-4">
                      <div className="flex items-start justify-between gap-3">
                        <div className="flex items-center gap-3.5">
                          <div className="w-12 h-12 rounded-2xl bg-[var(--accent-bg)] border border-[var(--accent)]/30 flex items-center justify-center text-[var(--accent)]">
                            <Laptop className="w-6 h-6" />
                          </div>
                          <div>
                            <h2 className="text-xl font-bold tracking-tight">Windows x64</h2>
                            <span className="mono text-xs text-[var(--text-3)]">Setup EXE · Portable ZIP</span>
                          </div>
                        </div>
                        <span className="mono text-[11px] font-semibold px-2.5 py-1 rounded-full bg-[color-mix(in_srgb,var(--good)_15%,transparent)] text-[var(--good)]">
                          推荐 · SHA-256 更新
                        </span>
                      </div>

                      <p className="text-sm text-[var(--text-2)] leading-relaxed">
                        内置官方 Authenticode 签名验证的 <code>wintun.dll (v0.14.1)</code> 与{' '}
                        <code>XoHelperService</code>，完整支持 TUN 透明代理、WFP Hard Kill Switch 与应用内 SHA-256 校验在线更新。
                      </p>

                      <div className="flex flex-wrap gap-2 mono text-[11px] text-[var(--text-3)]">
                        <span className="px-2.5 py-1 rounded-lg bg-[var(--surface-soft)] border border-[var(--hairline)]">
                          Windows 10 / 11 x64
                        </span>
                        <span className="px-2.5 py-1 rounded-lg bg-[var(--surface-soft)] border border-[var(--hairline)]">
                          DPAPI 加密 Root CA
                        </span>
                        <span className="px-2.5 py-1 rounded-lg bg-[var(--surface-soft)] border border-[var(--hairline)]">
                          {release.winSetupSize}
                        </span>
                      </div>
                    </div>

                    <div className="space-y-2.5 pt-2">
                      <MagneticButton
                        variant="primary"
                        href={release.winSetupUrl}
                        target="_blank"
                        rel="noreferrer"
                        className="w-full justify-between px-5 h-12"
                      >
                        <KineticRollText text={`下载 Windows 安装版 (${release.version})`} />
                        <ArrowDownToLine className="w-4 h-4" />
                      </MagneticButton>
                      <MagneticButton
                        variant="secondary"
                        href={release.winPortableUrl}
                        target="_blank"
                        rel="noreferrer"
                        className="w-full justify-between px-5 h-11 text-xs"
                      >
                        <span>下载免安装绿色版 (.zip · {release.winPortableSize})</span>
                        <ArrowDownToLine className="w-3.5 h-3.5 opacity-75" />
                      </MagneticButton>
                    </div>
                  </div>
                </ShaderPulsingFrame>
              </TiltCard>
            </motion.div>
          )}

          {showIos && (
            <motion.div
              key="ios-card"
              layout
              initial={{ opacity: 0, scale: 0.96, y: 16 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              exit={{ opacity: 0, scale: 0.95, y: 12 }}
              transition={{ duration: 0.35, ease: MOTION_EASE }}
            >
              <TiltCard>
                <SpotlightCard topAccent="var(--warn)" className="p-7 h-full flex flex-col justify-between gap-6">
                  <div className="space-y-4">
                    <div className="flex items-start justify-between gap-3">
                      <div className="flex items-center gap-3.5">
                        <div className="w-12 h-12 rounded-2xl bg-[color-mix(in_srgb,var(--warn)_14%,transparent)] border border-[var(--warn)]/30 flex items-center justify-center text-[var(--warn)]">
                          <Apple className="w-6 h-6" />
                        </div>
                        <div>
                          <h2 className="text-xl font-bold tracking-tight">iOS arm64</h2>
                          <span className="mono text-xs text-[var(--text-3)]">Unsigned IPA · KansoTunnel.appex</span>
                        </div>
                      </div>
                      <span className="mono text-[11px] font-semibold px-2.5 py-1 rounded-full bg-[color-mix(in_srgb,var(--warn)_15%,transparent)] text-[var(--warn)]">
                        TrollStore / 自签
                      </span>
                    </div>

                    <p className="text-sm text-[var(--text-2)] leading-relaxed">
                      纯净未签名 <code>Kanso-iOS-unsigned.ipa</code>，内含真实 <code>KansoTunnel.appex</code>{' '}
                      网络扩展与 iOS 26/27 原生 Liquid Glass 质感底栏，专为 <strong>TrollStore 巨魔</strong> 与{' '}
                      <strong>AltStore / SideStore / Sideloadly / Feather</strong> 构建。
                    </p>

                    <div className="flex flex-wrap gap-2 mono text-[11px] text-[var(--text-3)]">
                      <span className="px-2.5 py-1 rounded-lg bg-[var(--surface-soft)] border border-[var(--hairline)]">
                        iOS 17+ arm64
                      </span>
                      <span className="px-2.5 py-1 rounded-lg bg-[var(--surface-soft)] border border-[var(--hairline)]">
                        ios-low-mem ~18 MB
                      </span>
                      <span className="px-2.5 py-1 rounded-lg bg-[var(--surface-soft)] border border-[var(--hairline)]">
                        {release.iosIpaSize}
                      </span>
                    </div>
                  </div>

                  <div className="space-y-2.5 pt-2">
                    <MagneticButton
                      variant="secondary"
                      href={release.iosIpaUrl}
                      target="_blank"
                      rel="noreferrer"
                      className="w-full justify-between px-5 h-12"
                    >
                      <KineticRollText text={`下载 iOS 免签 IPA (${release.version})`} />
                      <ArrowDownToLine className="w-4 h-4" />
                    </MagneticButton>
                    <a
                      href={release.htmlUrl}
                      target="_blank"
                      rel="noreferrer"
                      className="w-full inline-flex items-center justify-center gap-1.5 h-11 rounded-xl text-xs text-[var(--text-3)] hover:text-[var(--text)] transition-colors"
                    >
                      <span>查看 GitHub Release 完整更新日志与 SHA-256 校验值</span>
                      <ExternalLink className="w-3.5 h-3.5" />
                    </a>
                  </div>
                </SpotlightCard>
              </TiltCard>
            </motion.div>
          )}
        </AnimatePresence>
      </div>

      {/* Self-Compile CLI Snippets with BenchoCopyButton */}
      <RevealSection className="space-y-4">
        <div className="flex items-center gap-2.5">
          <TerminalSquare className="w-5 h-5 text-[var(--accent)]" />
          <h2 className="text-xl font-bold tracking-tight">本地源码编译与校验</h2>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {BUILD_COMMANDS.map((item) => (
            <SpotlightCard key={item.title} className="p-4.5 flex flex-col justify-between gap-3">
              <div className="text-xs font-semibold text-[var(--text-2)]">{item.title}</div>
              <pre className="m-0 p-3 rounded-xl bg-[var(--canvas)]/80 border border-[var(--hairline)] mono text-[11px] text-[var(--text)] overflow-x-auto leading-relaxed">
                {item.cmd}
              </pre>
              <div className="flex justify-end">
                <BenchoCopyButton
                  text={item.cmd}
                  onCopied={() => onToast?.('已复制编译命令到剪贴板', 'good')}
                />
              </div>
            </SpotlightCard>
          ))}
        </div>
      </RevealSection>

      {/* AGPL-3.0-only License Panel */}
      <RevealSection>
        <SpotlightCard topAccent="var(--good)" className="p-7">
          <div className="flex flex-col md:flex-row items-start md:items-center gap-6">
            <img
              src="./assets/xo_core_badge_dark.png"
              alt="Xo Core Badge"
              className="w-15 h-15 rounded-full border border-[var(--hairline-strong)] shrink-0"
            />
            <div className="flex-1 space-y-1.5">
              <div className="flex flex-wrap items-center gap-2.5">
                <Scale className="w-4 h-4 text-[var(--good)]" />
                <h3 className="text-lg font-bold tracking-tight">GNU AGPL-3.0-only</h3>
                <span className="mono text-[11px] px-2 py-0.5 rounded-full bg-[var(--surface-soft)] text-[var(--text-3)]">
                  Strict Copyleft
                </span>
              </div>
              <p className="text-sm text-[var(--text-2)] leading-relaxed">
                Kanso × Xo 自有源码采用严格的 <strong>GNU Affero General Public License v3.0 only</strong> 许可。
                任何修改、分发或基于本项目提供网络服务的衍生作品，均须公开完整对应源代码。第三方组件许可详见{' '}
                <code>docs/THIRD_PARTY_NOTICES.md</code>。
              </p>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <MagneticButton
                variant="ghost"
                href="https://github.com/Kian0-cell/Kanso/blob/main/LICENSE"
                target="_blank"
                rel="noreferrer"
                className="h-10 px-4 text-xs"
              >
                <ShieldCheck className="w-4 h-4 text-[var(--good)]" />
                <span>阅读 LICENSE</span>
                <ExternalLink className="w-3.5 h-3.5 opacity-60" />
              </MagneticButton>
            </div>
          </div>
        </SpotlightCard>
      </RevealSection>
    </div>
  );
};
