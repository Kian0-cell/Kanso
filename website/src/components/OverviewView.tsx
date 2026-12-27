import React, { useState } from 'react';
import { AnimatePresence, motion } from 'motion/react';
import {
  Activity,
  ArrowRight,
  Cpu,
  Download,
  ExternalLink,
  Layers,
  Lock,
  Power,
  ShieldCheck,
  Sparkles,
  Wand2,
  Zap,
} from 'lucide-react';
import { HERO_METRICS, type PageId, type ProxyMode } from '../data/kansoData';
import type { ReleaseInfo } from '../hooks/useGitHubRelease';
import {
  SHADER_OPTIONS,
  ShaderPulsingFrame,
  type ShaderStyle,
} from './primitives/ShaderBackdrop';
import {
  AnimatedDataBeam,
  KineticRollText,
  MOTION_EASE,
  MagneticButton,
  NumberTicker,
  RevealSection,
  SPRING_SNAPPY,
  ShimmerBadge,
  SplitTextReveal,
  SpotlightCard,
  TiltCard,
} from './primitives/MotionPrimitives';

interface OverviewViewProps {
  release: ReleaseInfo;
  theme: 'dark' | 'light';
  onNavigate: (page: PageId) => void;
  shaderStyle: ShaderStyle;
  onShaderStyleChange: (style: ShaderStyle) => void;
}

const MARQUEE_TOKENS = [
  { label: 'X25519MLKEM768', sub: '后量子混合密钥' },
  { label: 'RFC 9637 ECH', sub: '加密客户端问候' },
  { label: 'XORULE mmap', sub: '零拷贝规则引擎' },
  { label: 'gotatun 0.11', sub: '纯 Rust WireGuard' },
  { label: 'Wintun v0.14.1', sub: 'Authenticode 签名' },
  { label: 'WFP Kill Switch', sub: '零泄漏硬熔断' },
  { label: 'DPAPI XODPAPI2', sub: 'Root CA 静态加密' },
  { label: 'QuickJS-NG', sub: '硬限额脚本沙盒' },
  { label: '0xdead10cc Safe', sub: 'iOS 扩展 18.4 MB' },
  { label: 'ArcSwap Hot-Reload', sub: '原子快照零断流' },
];

const MINI_MODE_INFO: Record<
  ProxyMode,
  { label: string; exit: string; isp: string; down: number; up: number; rtt: number }
> = {
  rule: { label: '分流', exit: '203.0.113.42 · JP', isp: '家庭宽带 · 原生', down: 212.9, up: 99.3, rtt: 28 },
  global: { label: '全局', exit: '198.51.100.88 · SG', isp: '商宽 · 低抖动', down: 348.6, up: 126.4, rtt: 38 },
  direct: { label: '直连', exit: 'Local NIC · Direct', isp: '本地宽带直出', down: 892.5, up: 268.0, rtt: 6 },
};

const BENTO_CONTAINER = {
  hidden: { opacity: 0 },
  show: {
    opacity: 1,
    transition: { staggerChildren: 0.08, delayChildren: 0.08 },
  },
};

const BENTO_ITEM = {
  hidden: { opacity: 0, y: 22, scale: 0.985 },
  show: { opacity: 1, y: 0, scale: 1, transition: { duration: 0.52, ease: MOTION_EASE } },
};

export const OverviewView: React.FC<OverviewViewProps> = ({
  release,
  theme,
  onNavigate,
  shaderStyle,
  onShaderStyleChange,
}) => {
  const [miniConnected, setMiniConnected] = useState(true);
  const [miniMode, setMiniMode] = useState<ProxyMode>('rule');
  const mini = MINI_MODE_INFO[miniMode];

  return (
    <div className="space-y-20 pb-16">
      {/* Monumental Editorial Hero + Interactive Mini-App Stage */}
      <section className="relative pt-6 md:pt-12 grid grid-cols-1 lg:grid-cols-12 gap-10 lg:gap-8 items-center">
        {/* Left Editorial Column */}
        <div className="lg:col-span-7 text-center lg:text-left space-y-6">
          {/* OriginKit Shimmer Eyebrow */}
          <motion.div
            initial={{ opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.45, ease: MOTION_EASE }}
            className="flex justify-center lg:justify-start"
          >
            <ShimmerBadge>
              <img src="./assets/xo_core_badge_dark.png" alt="Xo" className="w-5 h-5 rounded-full" />
              <span>
                powered by <strong className="text-[var(--text)] font-semibold">Xo</strong>
              </span>
              <span className="w-px h-3 bg-[var(--hairline-strong)]" />
              <span className="mono text-[var(--accent)]">Pure Rust · 0 Go</span>
              <span className="w-px h-3 bg-[var(--hairline-strong)]" />
              <span className="mono text-[var(--good)] font-semibold">{release.version}</span>
            </ShimmerBadge>
          </motion.div>

          {/* Kinetic Masked Split Headline */}
          <h1 className="text-4xl sm:text-6xl xl:text-[66px] font-bold tracking-[-0.042em] leading-[1.06]">
            <SplitTextReveal lines={['简素，克制，', '且彻底可控。']} accentLastLine delay={0.08} />
          </h1>

          <motion.p
            initial={{ opacity: 0, y: 14 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.52, delay: 0.24, ease: MOTION_EASE }}
            className="text-base sm:text-lg text-[var(--text-2)] max-w-xl mx-auto lg:mx-0 leading-relaxed"
          >
            面向 <strong className="text-[var(--text)] font-medium">Windows</strong> 与{' '}
            <strong className="text-[var(--text)] font-medium">iOS</strong> 的次世代代理客户端。搭载纯 Rust
            自研内核 <code>Xo</code>，只读 <code>mmap</code> 零拷贝规则引擎、后量子{' '}
            <code>X25519MLKEM768</code> 与三层正交协议栈。
          </motion.p>

          {/* Hover.dev Magnetic + Kinetic Roll CTA Row */}
          <motion.div
            initial={{ opacity: 0, y: 16 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.5, delay: 0.32, ease: MOTION_EASE }}
            className="flex flex-wrap items-center justify-center lg:justify-start gap-3 pt-1"
          >
            <MagneticButton
              variant="primary"
              onClick={() => onNavigate('download')}
              className="px-6 h-12 text-[15px]"
            >
              <Download className="w-4 h-4" />
              <KineticRollText text={`获取 Kanso (${release.version})`} />
            </MagneticButton>

            <MagneticButton
              variant="secondary"
              onClick={() => onNavigate('workbench')}
              className="px-5 h-12 text-[15px]"
            >
              <Activity className="w-4 h-4 text-[var(--good)]" />
              <KineticRollText text="体验内核工作台" />
              <ArrowRight className="w-4 h-4 opacity-70 transition-transform duration-300 group-hover:translate-x-1" />
            </MagneticButton>

            <MagneticButton
              variant="ghost"
              onClick={() => onNavigate('orb')}
              className="px-4 h-12 text-[14px]"
            >
              <Sparkles className="w-4 h-4 text-[var(--accent)]" />
              <span>Xo 智能诊断</span>
            </MagneticButton>
          </motion.div>

          {/* Paper Shaders Live 4-Engine Studio Bar */}
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            transition={{ duration: 0.5, delay: 0.42 }}
            className="flex flex-wrap items-center justify-center lg:justify-start gap-3 pt-2 text-xs text-[var(--text-3)]"
          >
            <div className="inline-flex flex-wrap items-center gap-1 p-1 rounded-full kanso-glass">
              <span className="inline-flex items-center gap-1.5 pl-2.5 pr-1 text-[11px] text-[var(--text-3)]">
                <Wand2 className="w-3.5 h-3.5 text-[var(--accent)]" />
                <span>着色器</span>
              </span>
              {SHADER_OPTIONS.map((sh) => {
                const active = shaderStyle === sh.id;
                return (
                  <button
                    key={sh.id}
                    type="button"
                    onClick={() => onShaderStyleChange(sh.id)}
                    className={`relative px-2.5 py-1 rounded-full text-[11px] font-medium cursor-pointer transition-colors border-0 bg-transparent ${
                      active ? 'text-white' : 'text-[var(--text-2)] hover:text-[var(--text)]'
                    }`}
                  >
                    {active && (
                      <motion.span
                        layoutId="hero-shader-pill"
                        transition={SPRING_SNAPPY}
                        className="absolute inset-0 rounded-full bg-[var(--accent)]"
                      />
                    )}
                    <span className="relative z-10">{sh.label}</span>
                  </button>
                );
              })}
            </div>
          </motion.div>
        </div>

        {/* Right Column: Live Interactive Kanso Studio Mini-Stage (Paper PulsingBorder + TiltCard) */}
        <motion.div
          initial={{ opacity: 0, scale: 0.94, y: 24 }}
          animate={{ opacity: 1, scale: 1, y: 0 }}
          transition={{ duration: 0.65, delay: 0.16, ease: MOTION_EASE }}
          className="lg:col-span-5"
        >
          <TiltCard>
            <ShaderPulsingFrame
              theme={theme}
              colors={miniConnected ? ['#7480ff', '#34d399', '#38bdf8'] : ['#525868', '#7480ff', '#38bdf8']}
            >
              <div className="kanso-glass rounded-[22px] p-5 sm:p-6 space-y-5 bg-[var(--surface-solid)]/90">
                {/* Mini App Top Bar */}
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2.5">
                    <img
                      src="./assets/kanso_logo_dark.png"
                      alt="Kanso"
                      className="w-7 h-7 object-contain"
                    />
                    <div>
                      <div className="text-xs font-bold tracking-tight text-[var(--text)]">
                        Kanso Live Preview
                      </div>
                      <div className="mono text-[10px] text-[var(--text-3)]">
                        Xo Kernel · {miniConnected ? 'RUNNING' : 'STANDBY'}
                      </div>
                    </div>
                  </div>

                  {/* Interactive Power Toggle Orb */}
                  <motion.button
                    type="button"
                    whileTap={{ scale: 0.9 }}
                    onClick={() => setMiniConnected((v) => !v)}
                    aria-label="切换预览连接状态"
                    className={`w-10 h-10 rounded-full flex items-center justify-center cursor-pointer border transition-all ${
                      miniConnected
                        ? 'bg-[var(--good)]/18 border-[var(--good)]/50 text-[var(--good)] shadow-[0_0_24px_-4px_var(--good)]'
                        : 'bg-[var(--surface-soft)] border-[var(--hairline-strong)] text-[var(--text-3)]'
                    }`}
                  >
                    <Power className="w-4.5 h-4.5" />
                  </motion.button>
                </div>

                {/* Live Exit IP & Latency Pill */}
                <div className="rounded-2xl p-4 bg-[var(--surface-soft)] border border-[var(--hairline)] space-y-3">
                  <div className="flex items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-2 text-[11px] font-medium">
                      <span
                        className={`w-2 h-2 rounded-full ${
                          miniConnected ? 'bg-[var(--good)] animate-pulse' : 'bg-[var(--text-3)]'
                        }`}
                      />
                      <span className="text-[var(--text-2)]">
                        {miniConnected ? '已建立加密隧道' : '代理未运行'}
                      </span>
                    </span>
                    <span className="mono text-[10.5px] px-2 py-0.5 rounded-full bg-[color-mix(in_srgb,var(--good)_15%,transparent)] text-[var(--good)]">
                      {miniConnected ? mini.isp : '点击右上开关启动'}
                    </span>
                  </div>

                  <AnimatePresence mode="wait">
                    <motion.div
                      key={`${miniConnected}-${miniMode}`}
                      initial={{ opacity: 0, y: 6 }}
                      animate={{ opacity: 1, y: 0 }}
                      exit={{ opacity: 0, y: -6 }}
                      transition={{ duration: 0.22 }}
                      className="flex items-baseline justify-between gap-2"
                    >
                      <span className="mono text-lg font-bold tracking-tight text-[var(--text)]">
                        {miniConnected ? mini.exit : '— . — . — . —'}
                      </span>
                      <span className="mono text-xs font-semibold text-[var(--good)]">
                        {miniConnected ? `优 · ${mini.rtt} ms` : '— ms'}
                      </span>
                    </motion.div>
                  </AnimatePresence>

                  {/* Mode Segmented Switcher */}
                  <div className="grid grid-cols-3 gap-1 p-1 rounded-xl bg-[var(--canvas)]/65 border border-[var(--hairline)]">
                    {(['rule', 'global', 'direct'] as const).map((m) => (
                      <button
                        key={m}
                        type="button"
                        onClick={() => setMiniMode(m)}
                        className={`relative py-1.5 rounded-lg text-[11px] font-semibold cursor-pointer border-0 bg-transparent transition-colors ${
                          miniMode === m ? 'text-white' : 'text-[var(--text-2)] hover:text-[var(--text)]'
                        }`}
                      >
                        {miniMode === m && (
                          <motion.span
                            layoutId="mini-hero-mode"
                            transition={SPRING_SNAPPY}
                            className="absolute inset-0 rounded-lg bg-[var(--accent)]"
                          />
                        )}
                        <span className="relative z-10">{MINI_MODE_INFO[m].label}</span>
                      </button>
                    ))}
                  </div>
                </div>

                {/* Live Animated Data Conduit Beam */}
                <AnimatedDataBeam
                  nodes={[
                    { label: 'App', sub: 'TUN / Mix', color: '#7480ff' },
                    { label: 'XORULE', sub: '49 µs', color: '#38bdf8' },
                    { label: 'MLKEM', sub: 'PQ TLS', color: '#34d399' },
                  ]}
                />

                {/* Dual Mini Speed Readouts */}
                <div className="grid grid-cols-2 gap-3">
                  <div className="rounded-xl p-3 bg-[var(--surface-soft)] border border-[var(--hairline)]">
                    <div className="text-[10.5px] text-[var(--text-3)] mb-0.5">下行峰值</div>
                    <div className="text-lg font-bold text-[var(--text)]">
                      <NumberTicker
                        value={miniConnected ? mini.down : 0}
                        decimals={1}
                        suffix=" Mbps"
                      />
                    </div>
                  </div>
                  <div className="rounded-xl p-3 bg-[var(--surface-soft)] border border-[var(--hairline)]">
                    <div className="text-[10.5px] text-[var(--text-3)] mb-0.5">上行峰值</div>
                    <div className="text-lg font-bold text-[var(--accent)]">
                      <NumberTicker
                        value={miniConnected ? mini.up : 0}
                        decimals={1}
                        suffix=" Mbps"
                      />
                    </div>
                  </div>
                </div>
              </div>
            </ShaderPulsingFrame>
          </TiltCard>
        </motion.div>
      </section>

      {/* Awesmos Infinite Velocity Marquee Strip */}
      <RevealSection>
        <div className="kanso-marquee-wrap kanso-marquee-mask overflow-hidden py-1">
          <div className="kanso-marquee-track gap-3">
            {[...MARQUEE_TOKENS, ...MARQUEE_TOKENS].map((item, idx) => (
              <div
                key={`${item.label}-${idx}`}
                className="inline-flex items-center gap-2.5 px-4 py-2 rounded-full kanso-glass text-xs shrink-0"
              >
                <span className="w-1.5 h-1.5 rounded-full bg-[var(--accent)]" />
                <span className="mono font-semibold text-[var(--text)]">{item.label}</span>
                <span className="text-[var(--text-3)]">{item.sub}</span>
              </div>
            ))}
          </div>
        </div>
      </RevealSection>

      {/* Hairline Architectural Metric Ledger */}
      <RevealSection>
        <section
          className="kanso-glass rounded-[24px] overflow-hidden grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 divide-x divide-[var(--hairline)]"
          aria-label="核心工程指标"
        >
          {HERO_METRICS.map((m, idx) => (
            <div key={idx} className="p-6 text-center hover:bg-[var(--surface-soft)] transition-colors">
              <div className="text-2xl sm:text-3xl font-bold tracking-tight text-[var(--text)] mb-1">
                <NumberTicker value={m.value} prefix={m.prefix} suffix={m.suffix} />
              </div>
              <div className="text-xs font-medium text-[var(--text-2)]">{m.label}</div>
              <div className="text-[11px] mono text-[var(--text-3)] mt-1">{m.detail}</div>
            </div>
          ))}
        </section>
      </RevealSection>

      {/* Awesmos Editorial 12-Col Bento Showcase */}
      <section className="space-y-8">
        <RevealSection className="flex flex-col md:flex-row md:items-end justify-between gap-4">
          <div>
            <span className="mono text-[11px] font-semibold tracking-[0.18em] text-[var(--accent)] uppercase">
              ARCHITECTURE &amp; STUDIO CRAFT
            </span>
            <h2 className="text-2xl sm:text-4xl font-bold tracking-[-0.03em] mt-2">每一层，皆有边界。</h2>
            <p className="text-sm sm:text-base text-[var(--text-2)] mt-2 max-w-xl">
              摒弃堆砌与黑盒，将复杂度收拢进严谨的 Rust 类型系统、零拷贝 <code>mmap</code> 引擎与原生视觉动效之中。
            </p>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('architecture')}
            className="inline-flex items-center gap-2 text-xs font-semibold text-[var(--accent)] hover:underline cursor-pointer self-start md:self-auto bg-transparent border-0 p-0"
          >
            <span>交互式探索三层协议栈</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </RevealSection>

        <motion.div
          variants={BENTO_CONTAINER}
          initial="hidden"
          whileInView="show"
          viewport={{ once: true, amount: 0.1 }}
          className="grid grid-cols-1 md:grid-cols-12 gap-4"
        >
          {/* Card 01: Flagship BorderBeam Card */}
          <motion.div variants={BENTO_ITEM} className="md:col-span-7">
            <SpotlightCard beam topAccent="var(--accent)" className="p-7 h-full">
              <div className="flex flex-col h-full gap-4">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2.5 mono text-[11px]">
                    <span className="text-[var(--accent)] font-semibold">01</span>
                    <span className="text-[var(--text-3)] tracking-[0.14em]">ORTHOGONAL MATRIX</span>
                  </div>
                  <Layers className="w-4 h-4 text-[var(--accent)]" />
                </div>
                <div>
                  <h3 className="text-xl font-semibold tracking-tight mb-2">三层正交协议栈</h3>
                  <p className="text-sm text-[var(--text-2)] leading-relaxed">
                    将 <code>Protocol × Security × Transport</code> 彻底解耦，杜绝组合爆炸与隐式降级。完整覆盖
                    Tier 1 主流抗审查协议与 Tier 2 现代帧隧道，并内置 RFC 8305 Happy Eyeballs 与 4 MB BDP 调优。
                  </p>
                </div>
                <div className="mt-auto pt-3 flex flex-wrap gap-2">
                  {[
                    'VLESS · REALITY',
                    'XTLS Vision',
                    'XHTTP · MLKEM768',
                    'Shadowsocks 2022',
                    'Hysteria2',
                    'Trojan',
                    'AnyTLS',
                    'WireGuard · gotatun',
                  ].map((pill) => (
                    <motion.span
                      key={pill}
                      whileHover={{ y: -2, scale: 1.04 }}
                      transition={SPRING_SNAPPY}
                      onClick={() => onNavigate('architecture')}
                      className="mono text-[11px] px-2.5 py-1 rounded-full bg-[var(--surface-soft)] border border-[var(--hairline)] text-[var(--text-2)] hover:text-[var(--text)] hover:border-[var(--accent)] transition-colors cursor-pointer"
                    >
                      {pill}
                    </motion.span>
                  ))}
                </div>
              </div>
            </SpotlightCard>
          </motion.div>

          {/* Card 02: Compilation Isolation + Visual Memory Budget Comparator */}
          <motion.div variants={BENTO_ITEM} className="md:col-span-5">
            <SpotlightCard topAccent="var(--accent-2)" className="p-7 h-full">
              <div className="flex flex-col h-full gap-4">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2.5 mono text-[11px]">
                    <span className="text-[var(--good)] font-semibold">02</span>
                    <span className="text-[var(--text-3)] tracking-[0.14em]">ZERO-COPY MMAP</span>
                  </div>
                  <Cpu className="w-4 h-4 text-[var(--good)]" />
                </div>
                <div>
                  <h3 className="text-xl font-semibold tracking-tight mb-2">iOS 50 MB 内存硬红线</h3>
                  <p className="text-sm text-[var(--text-2)] leading-relaxed">
                    规则与脚本全部在主 App 离线预编译；隧道扩展只做只读 <code>mmap</code> 装载，彻底消除 Go GC
                    尖峰与 <code>0xdead10cc</code>。
                  </p>
                </div>

                {/* Live Animated Memory Budget Bars */}
                <div className="mt-auto pt-2 space-y-3">
                  <div className="space-y-1">
                    <div className="flex items-center justify-between text-[11px] mono">
                      <span className="text-[var(--good)] font-semibold">Xo Rust (ios-low-mem)</span>
                      <span className="text-[var(--text)]">18.4 MB / 50 MB</span>
                    </div>
                    <div className="h-2 rounded-full bg-[var(--surface-soft)] overflow-hidden">
                      <motion.div
                        initial={{ width: 0 }}
                        whileInView={{ width: '36.8%' }}
                        viewport={{ once: true }}
                        transition={{ duration: 0.9, ease: MOTION_EASE }}
                        className="h-full rounded-full bg-gradient-to-r from-[var(--good)] to-[var(--accent-3)]"
                      />
                    </div>
                  </div>
                  <div className="space-y-1 opacity-70">
                    <div className="flex items-center justify-between text-[11px] mono">
                      <span className="text-[var(--text-3)]">传统 Go 运行时内核</span>
                      <span className="text-[var(--danger)]">~46.8 MB (易 OOM)</span>
                    </div>
                    <div className="h-2 rounded-full bg-[var(--surface-soft)] overflow-hidden">
                      <motion.div
                        initial={{ width: 0 }}
                        whileInView={{ width: '93.6%' }}
                        viewport={{ once: true }}
                        transition={{ duration: 0.9, delay: 0.12, ease: MOTION_EASE }}
                        className="h-full rounded-full bg-[var(--danger)]/75"
                      />
                    </div>
                  </div>
                </div>
              </div>
            </SpotlightCard>
          </motion.div>

          {/* Card 03: Post-Quantum TLS & Anti-DPI */}
          <motion.div variants={BENTO_ITEM} className="md:col-span-5">
            <SpotlightCard topAccent="var(--accent-3)" className="p-7 h-full">
              <div className="flex flex-col h-full gap-4">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2.5 mono text-[11px]">
                    <span className="text-[var(--accent-3)] font-semibold">03</span>
                    <span className="text-[var(--text-3)] tracking-[0.14em]">PQ TLS · ANTI-DPI</span>
                  </div>
                  <Lock className="w-4 h-4 text-[var(--accent-3)]" />
                </div>
                <div>
                  <h3 className="text-xl font-semibold tracking-tight mb-2">后量子加密与浏览器指纹模拟</h3>
                  <p className="text-sm text-[var(--text-2)] leading-relaxed">
                    全仓统一 <code>aws-lc-rs</code>，默认启用 <code>X25519MLKEM768</code> + <code>RFC 9637 ECH</code>，
                    配合 Chrome GREASE / 扩展随机置换与 <code>16–48B</code> 首包抗分片。
                  </p>
                </div>

                {/* Animated ClientHello Fragmentation Visual */}
                <div className="mt-auto pt-2 flex items-center gap-1.5">
                  {['GREASE', '16B', '32B', 'MLKEM', 'ECH', 'ALPS'].map((frag, idx) => (
                    <motion.div
                      key={frag}
                      initial={{ opacity: 0, y: 8 }}
                      whileInView={{ opacity: 1, y: 0 }}
                      viewport={{ once: true }}
                      transition={{ delay: 0.12 + idx * 0.06, duration: 0.35 }}
                      whileHover={{ y: -3 }}
                      className="flex-1 text-center py-2 rounded-lg bg-[var(--surface-soft)] border border-[var(--hairline)] mono text-[10px] font-semibold text-[var(--accent-3)]"
                    >
                      {frag}
                    </motion.div>
                  ))}
                </div>
              </div>
            </SpotlightCard>
          </motion.div>

          {/* Card 04: End-to-End Security & Quick Navigation Portal */}
          <motion.div variants={BENTO_ITEM} className="md:col-span-7">
            <SpotlightCard topAccent="var(--warn)" className="p-7 h-full">
              <div className="flex flex-col h-full gap-4">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2.5 mono text-[11px]">
                    <span className="text-[var(--warn)] font-semibold">04</span>
                    <span className="text-[var(--text-3)] tracking-[0.14em]">HARDENED BY DEFAULT</span>
                  </div>
                  <ShieldCheck className="w-4 h-4 text-[var(--warn)]" />
                </div>
                <div>
                  <h3 className="text-xl font-semibold tracking-tight mb-2">全链路防泄漏与供应链校验</h3>
                  <p className="text-sm text-[var(--text-2)] leading-relaxed">
                    应用内更新强制校验 GitHub 官方域名白名单与 <code>.sha256</code> 哈希；订阅拉取强制经代理加密传输；
                    Windows <code>XoHelperService</code> 内置签名版 <code>wintun.dll</code> 与动态 WFP Hard Kill Switch。
                  </p>
                </div>
                <div className="mt-auto pt-2 flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap gap-2 mono text-[11px]">
                    <span className="px-2.5 py-1 rounded-lg bg-[var(--surface-soft)] border border-[var(--hairline)] text-[var(--good)]">
                      SHA-256 更新校验 ✓
                    </span>
                    <span className="px-2.5 py-1 rounded-lg bg-[var(--surface-soft)] border border-[var(--hairline)] text-[var(--accent)]">
                      HTTPS 出口探测 ✓
                    </span>
                    <span className="px-2.5 py-1 rounded-lg bg-[var(--surface-soft)] border border-[var(--hairline)] text-[var(--warn)]">
                      SNI 实时嗅探 ✓
                    </span>
                  </div>
                  <a
                    href="https://github.com/Kian0-cell/Kanso"
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1.5 text-xs font-semibold text-[var(--text-2)] hover:text-[var(--text)] transition-colors"
                  >
                    <Zap className="w-3.5 h-3.5 text-[var(--accent)]" />
                    <span>GitHub 源码审查</span>
                    <ExternalLink className="w-3 h-3" />
                  </a>
                </div>
              </div>
            </SpotlightCard>
          </motion.div>
        </motion.div>
      </section>
    </div>
  );
};
