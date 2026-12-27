import React, { useEffect, useRef, useState } from 'react';
import { AnimatePresence, motion } from 'motion/react';
import {
  CheckCircle2,
  Loader2,
  Play,
  RotateCcw,
  Send,
  Sparkles,
  Terminal,
  Wand2,
} from 'lucide-react';
import { ORB_SCENARIOS, type OrbScenario } from '../data/kansoData';
import { ShaderOrbCore } from './primitives/ShaderBackdrop';
import {
  BenchoCopyButton,
  MOTION_EASE,
  SPRING_SNAPPY,
  SpotlightCard,
} from './primitives/MotionPrimitives';

type AgentState = 'idle' | 'listening' | 'inspecting' | 'evaluating' | 'verified';

const STATE_CONFIG: Record<
  AgentState,
  {
    label: string;
    short: string;
    en: string;
    colors: string[];
    speed: number;
    dotColor: string;
    ringScale: number;
    waveAmp: number;
  }
> = {
  idle: {
    label: '待命就绪',
    short: '待命',
    en: 'IDLE · READY',
    colors: ['#7480ff', '#38bdf8', '#34d399'],
    speed: 0.35,
    dotColor: '#7480ff',
    ringScale: 1,
    waveAmp: 0.25,
  },
  listening: {
    label: '监听输入中',
    short: '监听',
    en: 'LISTENING',
    colors: ['#34d399', '#38bdf8', '#7480ff'],
    speed: 0.85,
    dotColor: '#34d399',
    ringScale: 1.04,
    waveAmp: 0.58,
  },
  inspecting: {
    label: '深度探测中',
    short: '探测',
    en: 'INSPECTING KERNEL',
    colors: ['#38bdf8', '#818cf8', '#a855f7'],
    speed: 1.4,
    dotColor: '#38bdf8',
    ringScale: 1.08,
    waveAmp: 0.9,
  },
  evaluating: {
    label: '规则求值与校验',
    short: '求值',
    en: 'EVALUATING IR',
    colors: ['#fbbf24', '#7480ff', '#34d399'],
    speed: 1.85,
    dotColor: '#fbbf24',
    ringScale: 1.11,
    waveAmp: 1.0,
  },
  verified: {
    label: '诊断完成 · 全部通过',
    short: '完成',
    en: 'VERIFIED · PASS',
    colors: ['#34d399', '#38bdf8', '#7480ff'],
    speed: 0.52,
    dotColor: '#34d399',
    ringScale: 1.02,
    waveAmp: 0.36,
  },
};

const FOLLOWUP_PROMPTS = [
  'youtube.com',
  'api.openai.com',
  'github.com',
  'cloudflare.com',
];

export const OrbDiagnosticsView: React.FC<{
  theme: 'dark' | 'light';
  onToast?: (text: string, tone?: 'good' | 'accent') => void;
}> = ({ theme, onToast }) => {
  const [scenario, setScenario] = useState<OrbScenario>(ORB_SCENARIOS[0]);
  const [agentState, setAgentState] = useState<AgentState>('verified');
  const [completedSteps, setCompletedSteps] = useState<number>(ORB_SCENARIOS[0].steps.length);
  const [typedSummary, setTypedSummary] = useState<string>(ORB_SCENARIOS[0].summary);
  const [customInput, setCustomInput] = useState('');
  const [history, setHistory] = useState<string[]>([ORB_SCENARIOS[0].title]);
  const timersRef = useRef<number[]>([]);

  const clearTimers = () => {
    timersRef.current.forEach((id) => window.clearTimeout(id));
    timersRef.current = [];
  };

  useEffect(() => clearTimers, []);

  const runScenario = (next: OrbScenario) => {
    clearTimers();
    setScenario(next);
    setAgentState('inspecting');
    setCompletedSteps(0);
    setTypedSummary('');
    setHistory((prev) => [next.title, ...prev.filter((t) => t !== next.title)].slice(0, 4));

    next.steps.forEach((_, idx) => {
      const t = window.setTimeout(() => {
        setCompletedSteps(idx + 1);
        if (idx === Math.floor(next.steps.length / 2)) {
          setAgentState('evaluating');
        }
      }, 360 * (idx + 1));
      timersRef.current.push(t);
    });

    const summaryStart = 360 * next.steps.length + 200;
    const tDone = window.setTimeout(() => {
      setAgentState('verified');
      const chars = Array.from(next.summary);
      let cursor = 0;
      const stepChars = () => {
        cursor = Math.min(chars.length, cursor + 4);
        setTypedSummary(chars.slice(0, cursor).join(''));
        if (cursor < chars.length) {
          const nextTick = window.setTimeout(stepChars, 20);
          timersRef.current.push(nextTick);
        }
      };
      stepChars();
    }, summaryStart);
    timersRef.current.push(tDone);
  };

  const triggerDomainTrace = (raw: string) => {
    const cleaned = raw.trim();
    if (!cleaned) return;
    const domain = cleaned.replace(/^https?:\/\//, '').split('/')[0] || 'example.com';
    const customScenario: OrbScenario = {
      id: `custom-${Date.now()}`,
      title: `实时模拟 · ${domain}`,
      query: `xo-cli sim --domain ${domain} --ja4-check --trace`,
      badge: 'CUSTOM TRACE',
      steps: [
        {
          tool: 'DNS / Fake-IP 解析',
          status: 'DoH 1.1.1.1',
          detail: `目标 ${domain} 触发 serveStale 乐观缓存，零阻塞返回（HTTPS/SVCB 瞬时 NOERROR）`,
          duration: '0.8 ms',
        },
        {
          tool: 'XORULE 只读 mmap 匹配',
          status: 'fst + prefix-trie',
          detail: `唯一求值器 xo-router::evaluate("${domain}") 无锁完成`,
          duration: '34 µs',
        },
        {
          tool: '后量子 TLS 握手预测',
          status: 'X25519MLKEM768',
          detail: 'aws-lc-rs ECH + Chrome GREASE + 16–48B 随机分片就绪',
          duration: '1.3 ms',
        },
        {
          tool: '出口策略确认',
          status: 'PROXY · Auto-Optimal',
          detail: `为 ${domain} 锁定最优低抖动节点并启用 Happy Eyeballs`,
          duration: '0.2 ms',
        },
      ],
      summary: `已完成对 ${domain} 的端到端内核模拟：DNS 零泄漏解析、XORULE 34 µs 零拷贝匹配、后量子 X25519MLKEM768 + ECH 就绪，可直接下发至数据平面。`,
      metrics: [
        { k: '目标域名', v: domain, tone: 'accent' },
        { k: '求值耗时', v: '34 µs', tone: 'good' },
        { k: '安全等级', v: 'PQ + ECH ✓', tone: 'good' },
      ],
    };
    setCustomInput('');
    runScenario(customScenario);
  };

  const handleCustomSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    triggerDomainTrace(customInput);
  };

  const cfg = STATE_CONFIG[agentState];

  return (
    <div className="space-y-10 pb-16">
      {/* Header */}
      <motion.section
        initial={{ opacity: 0, y: 16 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.45, ease: MOTION_EASE }}
        className="space-y-2.5"
      >
        <div className="inline-flex items-center gap-2 mono text-[11px] font-semibold tracking-[0.18em] text-[var(--accent)] uppercase">
          <Sparkles className="w-3.5 h-3.5" />
          <span>ORBUI · PAPER SHADERS DUAL-CORE · XO AGENT CONSOLE</span>
        </div>
        <h1 className="text-3xl sm:text-5xl font-bold tracking-[-0.035em]">Xo 智能内核诊断台</h1>
        <p className="text-sm sm:text-base text-[var(--text-2)] max-w-2xl">
          结合 <code>OrbUI</code> 多态智能体状态球、<code>SmokeRing + DotOrbit</code> 双层 WebGL 着色器与流式推理追踪，
          可视化演示 <code>xo-cli</code> 规则求值、后量子 JA4 自检、iOS 内存红线与 MITM 沙盒验证。
        </p>
      </motion.section>

      {/* Main Split Workspace */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Left: Reactive Dual-Layer WebGL Orb + State Switcher */}
        <SpotlightCard
          beam
          topAccent={cfg.dotColor}
          className="p-6 lg:col-span-5 flex flex-col items-center text-center"
        >
          {/* Live Agent Status Pill */}
          <AnimatePresence mode="wait">
            <motion.div
              key={agentState}
              initial={{ opacity: 0, y: -8, scale: 0.94 }}
              animate={{ opacity: 1, y: 0, scale: 1 }}
              exit={{ opacity: 0, y: 8, scale: 0.94 }}
              transition={SPRING_SNAPPY}
              className="inline-flex items-center gap-2 px-3.5 py-1.5 rounded-full bg-[var(--surface-soft)] border border-[var(--hairline-strong)] mb-4"
            >
              <span
                className="w-2 h-2 rounded-full"
                style={{
                  backgroundColor: cfg.dotColor,
                  boxShadow: `0 0 12px ${cfg.dotColor}`,
                }}
              />
              <span className="text-xs font-semibold text-[var(--text)]">{cfg.label}</span>
              <span className="mono text-[10px] text-[var(--text-3)]">{cfg.en}</span>
            </motion.div>
          </AnimatePresence>

          {/* Reactive Orb Container */}
          <div className="relative w-56 h-56 sm:w-64 sm:h-64 flex items-center justify-center my-2">
            {/* Concentric Breathing Signal Rings */}
            <motion.div
              animate={{ scale: [1, cfg.ringScale + 0.08, 1], opacity: [0.22, 0.5, 0.22] }}
              transition={{ duration: agentState === 'idle' ? 3.8 : 1.5, repeat: Infinity, ease: 'easeInOut' }}
              className="absolute inset-2 rounded-full border border-[var(--accent)]/40 pointer-events-none"
            />
            <motion.div
              animate={{ rotate: 360 }}
              transition={{ duration: agentState === 'evaluating' ? 9 : 24, repeat: Infinity, ease: 'linear' }}
              className="absolute -inset-2 rounded-full border border-dashed border-[var(--good)]/30 pointer-events-none"
            />

            {/* Dual-Layer Paper Shaders Orb (SmokeRing + DotOrbit) */}
            <motion.div
              animate={{ scale: cfg.ringScale }}
              transition={SPRING_SNAPPY}
              className="relative w-48 h-48 sm:w-56 sm:h-56 rounded-full overflow-hidden shadow-[0_0_64px_-12px_var(--accent-glow)]"
            >
              <ShaderOrbCore theme={theme} colors={cfg.colors} speed={cfg.speed} />
              <div className="absolute inset-0 flex items-center justify-center pointer-events-none">
                <img
                  src="./assets/xo_core_badge_dark.png"
                  alt="Xo Core"
                  className="w-12 h-12 rounded-full shadow-lg border border-white/20"
                />
              </div>
            </motion.div>
          </div>

          {/* OrbUI Reactive Audio-Like Signal Equalizer */}
          <div className="flex items-center justify-center gap-1 h-7 my-2" aria-hidden="true">
            {[0.4, 0.75, 1.0, 0.65, 0.9, 0.5, 0.85, 0.6, 0.95, 0.45].map((seed, idx) => (
              <motion.span
                key={idx}
                animate={{
                  height: [
                    `${Math.max(4, seed * 8 * cfg.waveAmp)}px`,
                    `${Math.max(6, seed * 24 * cfg.waveAmp)}px`,
                    `${Math.max(4, seed * 8 * cfg.waveAmp)}px`,
                  ],
                }}
                transition={{
                  duration: 0.7 + (idx % 4) * 0.16,
                  repeat: Infinity,
                  ease: 'easeInOut',
                  delay: idx * 0.05,
                }}
                className="w-1 rounded-full"
                style={{ backgroundColor: cfg.dotColor }}
              />
            ))}
          </div>

          {/* Interactive OrbUI State Preview Pills */}
          <div className="flex flex-wrap items-center justify-center gap-1 p-1 rounded-xl bg-[var(--surface-soft)] border border-[var(--hairline)] mb-5">
            {(['idle', 'listening', 'inspecting', 'evaluating', 'verified'] as const).map((st) => {
              const active = agentState === st;
              return (
                <button
                  key={st}
                  type="button"
                  onClick={() => setAgentState(st)}
                  className={`relative px-2.5 py-1 rounded-lg text-[10.5px] font-semibold cursor-pointer border-0 bg-transparent transition-colors ${
                    active ? 'text-white' : 'text-[var(--text-3)] hover:text-[var(--text)]'
                  }`}
                >
                  {active && (
                    <motion.span
                      layoutId="orb-state-pill"
                      transition={SPRING_SNAPPY}
                      className="absolute inset-0 rounded-lg bg-[var(--accent)]"
                    />
                  )}
                  <span className="relative z-10">{STATE_CONFIG[st].short}</span>
                </button>
              );
            })}
          </div>

          {/* Preset Diagnostic Scenarios */}
          <div className="w-full space-y-2 text-left">
            <div className="flex items-center justify-between px-1 mb-1">
              <span className="mono text-[10.5px] uppercase tracking-wider text-[var(--text-3)]">
                诊断剧本 (点击触发流式追踪)
              </span>
              <Wand2 className="w-3.5 h-3.5 text-[var(--accent)]" />
            </div>

            {ORB_SCENARIOS.map((sc) => {
              const active = scenario.id === sc.id;
              return (
                <motion.button
                  key={sc.id}
                  type="button"
                  whileHover={{ x: 3 }}
                  whileTap={{ scale: 0.985 }}
                  onClick={() => runScenario(sc)}
                  className={`w-full flex items-center justify-between gap-3 p-3 rounded-xl border text-left transition-colors cursor-pointer ${
                    active
                      ? 'bg-[var(--accent-bg)] border-[var(--accent)] text-[var(--text)]'
                      : 'bg-[var(--surface-soft)] border-[var(--hairline)] text-[var(--text-2)] hover:text-[var(--text)] hover:border-[var(--hairline-strong)]'
                  }`}
                >
                  <div className="min-w-0">
                    <div className="text-xs font-semibold truncate">{sc.title}</div>
                    <div className="mono text-[10px] text-[var(--text-3)] truncate mt-0.5">{sc.badge}</div>
                  </div>
                  <Play className={`w-3.5 h-3.5 shrink-0 ${active ? 'text-[var(--accent)]' : 'opacity-50'}`} />
                </motion.button>
              );
            })}
          </div>
        </SpotlightCard>

        {/* Right: Conversational Reasoning Stream & Interactive Prompt */}
        <div className="lg:col-span-7 space-y-4">
          <SpotlightCard className="p-6 space-y-5">
            {/* Command Header */}
            <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-[var(--hairline)]">
              <div className="flex items-center gap-2.5 min-w-0">
                <div className="w-8 h-8 rounded-xl bg-[var(--accent-bg)] border border-[var(--accent)]/30 flex items-center justify-center shrink-0">
                  <Terminal className="w-4 h-4 text-[var(--accent)]" />
                </div>
                <div className="min-w-0">
                  <div className="text-sm font-semibold text-[var(--text)]">{scenario.title}</div>
                  <div className="mono text-[11px] text-[var(--text-3)] truncate">{scenario.query}</div>
                </div>
              </div>
              <div className="flex items-center gap-2">
                <BenchoCopyButton
                  text={scenario.query}
                  label="复制命令"
                  onCopied={() => onToast?.('已复制 xo-cli 诊断命令', 'good')}
                />
                <motion.button
                  type="button"
                  whileTap={{ scale: 0.92, rotate: -90 }}
                  onClick={() => runScenario(scenario)}
                  className="p-2 rounded-lg bg-[var(--surface-soft)] border border-[var(--hairline)] text-[var(--text-2)] hover:text-[var(--text)] cursor-pointer"
                  title="重放诊断动画"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                </motion.button>
              </div>
            </div>

            {/* Tool Execution Trace Steps */}
            <div className="space-y-2.5">
              {scenario.steps.map((st, idx) => {
                const done = idx < completedSteps;
                const running = idx === completedSteps && agentState !== 'verified';
                return (
                  <motion.div
                    key={`${scenario.id}-step-${idx}`}
                    initial={{ opacity: 0, y: 10 }}
                    animate={{ opacity: done || running ? 1 : 0.35, y: 0 }}
                    transition={{ duration: 0.34, delay: idx * 0.05, ease: MOTION_EASE }}
                    className={`p-3.5 rounded-xl border transition-colors ${
                      done
                        ? 'bg-[var(--surface-soft)] border-[var(--hairline-strong)]'
                        : running
                        ? 'bg-[var(--accent-bg)] border-[var(--accent)]/50'
                        : 'bg-[var(--surface-soft)]/30 border-[var(--hairline)]'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2.5">
                        {done ? (
                          <motion.span
                            initial={{ scale: 0.5, rotate: -30 }}
                            animate={{ scale: 1, rotate: 0 }}
                            transition={SPRING_SNAPPY}
                            className="text-[var(--good)]"
                          >
                            <CheckCircle2 className="w-4 h-4" />
                          </motion.span>
                        ) : running ? (
                          <Loader2 className="w-4 h-4 text-[var(--accent)] animate-spin" />
                        ) : (
                          <span className="w-4 h-4 rounded-full border border-[var(--hairline-strong)] inline-block" />
                        )}
                        <span className="text-xs font-semibold text-[var(--text)]">{st.tool}</span>
                      </div>
                      <div className="flex items-center gap-2 mono text-[10.5px]">
                        <span className="text-[var(--accent)] font-medium">{st.status}</span>
                        <span className="text-[var(--text-3)]">{st.duration}</span>
                      </div>
                    </div>
                    <p className="text-xs text-[var(--text-2)] mt-1.5 pl-6.5 leading-relaxed">{st.detail}</p>
                  </motion.div>
                );
              })}
            </div>

            {/* Streaming Agent Summary Bubble */}
            <div className="rounded-2xl p-4.5 bg-[var(--canvas)]/70 border border-[var(--hairline-strong)] space-y-3">
              <div className="flex items-center justify-between">
                <span className="inline-flex items-center gap-1.5 mono text-[10.5px] font-semibold text-[var(--good)]">
                  <Sparkles className="w-3.5 h-3.5" />
                  <span>XO AGENT 结论输出</span>
                </span>
                <span className="mono text-[10px] text-[var(--text-3)]">
                  {history.length} 条会话追踪
                </span>
              </div>
              <p className="text-sm text-[var(--text)] leading-relaxed min-h-[44px]">
                {typedSummary || '正在收集内核快照与规则求值追踪…'}
                {agentState !== 'verified' && (
                  <span className="inline-block w-1.5 h-4 ml-1 bg-[var(--accent)] animate-pulse align-middle" />
                )}
              </p>

              {/* Result Metrics */}
              <div className="grid grid-cols-3 gap-2.5 pt-1">
                {scenario.metrics.map((m) => (
                  <div
                    key={m.k}
                    className="rounded-xl p-2.5 bg-[var(--surface-soft)] border border-[var(--hairline)]"
                  >
                    <div className="text-[10.5px] text-[var(--text-3)]">{m.k}</div>
                    <div
                      className={`mono text-xs font-bold mt-0.5 truncate ${
                        m.tone === 'good'
                          ? 'text-[var(--good)]'
                          : m.tone === 'warn'
                          ? 'text-[var(--warn)]'
                          : 'text-[var(--accent)]'
                      }`}
                    >
                      {m.v}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </SpotlightCard>

          {/* Interactive Custom Domain Simulator Input + Quick Chips */}
          <SpotlightCard className="p-4 space-y-3">
            <form onSubmit={handleCustomSubmit} className="flex items-center gap-2.5">
              <input
                type="text"
                value={customInput}
                onFocus={() => {
                  if (agentState === 'idle' || agentState === 'verified') setAgentState('listening');
                }}
                onBlur={() => {
                  if (agentState === 'listening') setAgentState('verified');
                }}
                onChange={(e) => setCustomInput(e.target.value)}
                placeholder="输入任意域名模拟 xo-cli 规则求值与后量子链路（如 youtube.com）"
                className="flex-1 h-10 px-3.5 rounded-xl bg-[var(--surface-soft)] border border-[var(--hairline)] focus:border-[var(--accent)] outline-none text-xs sm:text-sm text-[var(--text)] placeholder:text-[var(--text-3)] transition-colors"
              />
              <motion.button
                type="submit"
                whileTap={{ scale: 0.94 }}
                className="inline-flex items-center gap-1.5 px-4 h-10 rounded-xl bg-[var(--accent)] text-white text-xs font-semibold cursor-pointer border-0 shadow-md hover:brightness-110 transition-all shrink-0"
              >
                <span>模拟求值</span>
                <Send className="w-3.5 h-3.5" />
              </motion.button>
            </form>

            <div className="flex flex-wrap items-center gap-2">
              <span className="mono text-[10.5px] text-[var(--text-3)]">快速测试:</span>
              {FOLLOWUP_PROMPTS.map((dom) => (
                <button
                  key={dom}
                  type="button"
                  onClick={() => triggerDomainTrace(dom)}
                  className="mono text-[11px] px-2.5 py-1 rounded-full bg-[var(--surface-soft)] border border-[var(--hairline)] hover:border-[var(--accent)] text-[var(--text-2)] hover:text-[var(--text)] cursor-pointer transition-colors"
                >
                  {dom}
                </button>
              ))}
            </div>
          </SpotlightCard>
        </div>
      </div>
    </div>
  );
};
