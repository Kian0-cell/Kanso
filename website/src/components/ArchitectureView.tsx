import React, { useState } from 'react';
import { AnimatePresence, motion } from 'motion/react';
import {
  Boxes,
  CheckCircle2,
  ChevronDown,
  Cpu,
  Layers,
  Lock,
  Network,
  ShieldAlert,
} from 'lucide-react';
import { GUARDRAILS, PROTOCOL_LAYERS, RUST_CRATES } from '../data/kansoData';
import {
  AnimatedDataBeam,
  MOTION_EASE,
  RevealSection,
  SPRING_SNAPPY,
  SpotlightCard,
} from './primitives/MotionPrimitives';

export const ArchitectureView: React.FC = () => {
  const [selectedProtocol, setSelectedProtocol] = useState(PROTOCOL_LAYERS.protocol[0].id);
  const [selectedSecurity, setSelectedSecurity] = useState(PROTOCOL_LAYERS.security[0].id);
  const [selectedTransport, setSelectedTransport] = useState(PROTOCOL_LAYERS.transport[0].id);
  const [openGuardrail, setOpenGuardrail] = useState<number>(0);
  const [crateFilter, setCrateFilter] = useState<string>('ALL');

  const activeProto = PROTOCOL_LAYERS.protocol.find((p) => p.id === selectedProtocol)!;
  const activeSec = PROTOCOL_LAYERS.security.find((s) => s.id === selectedSecurity)!;
  const activeTrans = PROTOCOL_LAYERS.transport.find((t) => t.id === selectedTransport)!;

  const crateGroups = [
    { id: 'ALL', label: '全部 15' },
    { id: 'DATA', label: '数据平面' },
    { id: 'SEC', label: '安全与隐私' },
    { id: 'CTRL', label: '控制与平台' },
  ];

  const filteredCrates = RUST_CRATES.filter((c) => {
    if (crateFilter === 'ALL') return true;
    if (crateFilter === 'DATA') {
      return ['xo-router', 'xo-dns', 'xo-proto', 'xo-engine', 'xo-tun'].includes(c.name);
    }
    if (crateFilter === 'SEC') {
      return ['xo-tls', 'xo-mitm', 'xo-sync', 'xo-module', 'xo-diag'].includes(c.name);
    }
    return ['xo-core', 'xo-sub', 'xo-ipc', 'xo-ctl', 'xo-ffi'].includes(c.name);
  });

  return (
    <div className="space-y-16 pb-16">
      {/* Header */}
      <motion.section
        initial={{ opacity: 0, y: 16 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.45, ease: MOTION_EASE }}
        className="space-y-3"
      >
        <span className="mono text-[11px] font-semibold tracking-[0.18em] text-[var(--accent)] uppercase">
          INTERACTIVE PROTOCOL MATRIX · 15 RUST CRATES
        </span>
        <h1 className="text-3xl sm:text-5xl font-bold tracking-[-0.035em]">正交协议矩阵与安全边界</h1>
        <p className="text-sm sm:text-base text-[var(--text-2)] max-w-2xl">
          点击任意一层组合，实时观察 <code>Xo</code> 内核如何以强类型 IR 拼装{' '}
          <code>Protocol × Security × Transport</code> 数据平面，杜绝隐式降级与组合爆炸。
        </p>
      </motion.section>

      {/* Interactive 3-Layer Orthogonal Matrix */}
      <section className="space-y-5">
        {/* Live Composed Pipeline Banner + OriginKit Animated Data Beam */}
        <SpotlightCard beam topAccent="var(--accent)" className="p-5 sm:p-6 space-y-5">
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
            <div className="flex flex-wrap items-center gap-2.5">
              <span className="mono text-[11px] px-2.5 py-1 rounded-full bg-[var(--accent-bg)] text-[var(--accent)] font-semibold">
                ACTIVE IR SPEC
              </span>
              <AnimatePresence mode="wait">
                <motion.div
                  key={`${activeProto.id}-${activeSec.id}-${activeTrans.id}`}
                  initial={{ opacity: 0, y: 8, filter: 'blur(4px)' }}
                  animate={{ opacity: 1, y: 0, filter: 'blur(0px)' }}
                  exit={{ opacity: 0, y: -8, filter: 'blur(4px)' }}
                  transition={{ duration: 0.24, ease: MOTION_EASE }}
                  className="flex flex-wrap items-center gap-2 mono text-sm sm:text-base font-semibold"
                >
                  <span className="text-[var(--text)]">{activeProto.name}</span>
                  <span className="text-[var(--accent)]">×</span>
                  <span className="text-[var(--good)]">{activeSec.name}</span>
                  <span className="text-[var(--accent)]">×</span>
                  <span className="text-[var(--accent-3)]">{activeTrans.name}</span>
                </motion.div>
              </AnimatePresence>
            </div>

            <div className="flex flex-wrap items-center gap-2 mono text-[11px]">
              <span className="px-2.5 py-1 rounded-lg bg-[var(--surface-soft)] border border-[var(--hairline)] text-[var(--text-2)]">
                开销 {activeProto.latencyDelta}
              </span>
              <span className="px-2.5 py-1 rounded-lg bg-[var(--surface-soft)] border border-[var(--hairline)] text-[var(--good)]">
                安全 {activeSec.tag}
              </span>
              <span className="px-2.5 py-1 rounded-lg bg-[var(--surface-soft)] border border-[var(--hairline)] text-[var(--accent-3)]">
                传输 {activeTrans.latencyDelta}
              </span>
            </div>
          </div>

          <AnimatedDataBeam
            nodes={[
              { label: 'Inbound', sub: 'TUN / Mix', color: '#9ea6ba' },
              { label: activeProto.name, sub: activeProto.tag, color: '#7480ff' },
              { label: activeSec.name, sub: activeSec.tag, color: '#34d399' },
              { label: activeTrans.name, sub: activeTrans.latencyDelta, color: '#38bdf8' },
            ]}
          />
        </SpotlightCard>

        {/* 3 Columns Selector */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          {/* Layer 1: Protocol */}
          <SpotlightCard className="p-5">
            <div className="flex items-center gap-2 mb-4">
              <Layers className="w-4 h-4 text-[var(--accent)]" />
              <h2 className="text-sm font-semibold tracking-tight">Layer 1 · 代理协议 (Protocol)</h2>
            </div>
            <div className="space-y-2">
              {PROTOCOL_LAYERS.protocol.map((item) => {
                const selected = item.id === selectedProtocol;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setSelectedProtocol(item.id)}
                    className={`relative w-full text-left p-3.5 rounded-xl border transition-colors cursor-pointer ${
                      selected
                        ? 'border-[var(--accent)] bg-[var(--accent-bg)]'
                        : 'border-[var(--hairline)] bg-[var(--surface-soft)] hover:border-[var(--hairline-strong)]'
                    }`}
                  >
                    {selected && (
                      <motion.div
                        layoutId="proto-active"
                        transition={SPRING_SNAPPY}
                        className="absolute left-0 top-2.5 bottom-2.5 w-1 rounded-r-full bg-[var(--accent)]"
                      />
                    )}
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-sm text-[var(--text)]">{item.name}</span>
                      <span className="mono text-[10px] px-2 py-0.5 rounded-full bg-[var(--surface)] border border-[var(--hairline)] text-[var(--text-3)]">
                        {item.tag}
                      </span>
                    </div>
                    <p className="text-xs text-[var(--text-2)] mt-1 leading-relaxed">{item.desc}</p>
                  </button>
                );
              })}
            </div>
          </SpotlightCard>

          {/* Layer 2: Security */}
          <SpotlightCard className="p-5">
            <div className="flex items-center gap-2 mb-4">
              <Lock className="w-4 h-4 text-[var(--good)]" />
              <h2 className="text-sm font-semibold tracking-tight">Layer 2 · 安全与指纹 (Security)</h2>
            </div>
            <div className="space-y-2">
              {PROTOCOL_LAYERS.security.map((item) => {
                const selected = item.id === selectedSecurity;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setSelectedSecurity(item.id)}
                    className={`relative w-full text-left p-3.5 rounded-xl border transition-colors cursor-pointer ${
                      selected
                        ? 'border-[var(--good)] bg-[color-mix(in_srgb,var(--good)_12%,transparent)]'
                        : 'border-[var(--hairline)] bg-[var(--surface-soft)] hover:border-[var(--hairline-strong)]'
                    }`}
                  >
                    {selected && (
                      <motion.div
                        layoutId="sec-active"
                        transition={SPRING_SNAPPY}
                        className="absolute left-0 top-2.5 bottom-2.5 w-1 rounded-r-full bg-[var(--good)]"
                      />
                    )}
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-sm text-[var(--text)]">{item.name}</span>
                      <span className="mono text-[10px] px-2 py-0.5 rounded-full bg-[var(--surface)] border border-[var(--hairline)] text-[var(--good)]">
                        {item.tag}
                      </span>
                    </div>
                    <p className="text-xs text-[var(--text-2)] mt-1 leading-relaxed">{item.desc}</p>
                  </button>
                );
              })}
            </div>
          </SpotlightCard>

          {/* Layer 3: Transport */}
          <SpotlightCard className="p-5">
            <div className="flex items-center gap-2 mb-4">
              <Network className="w-4 h-4 text-[var(--accent-3)]" />
              <h2 className="text-sm font-semibold tracking-tight">Layer 3 · 承载传输 (Transport)</h2>
            </div>
            <div className="space-y-2">
              {PROTOCOL_LAYERS.transport.map((item) => {
                const selected = item.id === selectedTransport;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setSelectedTransport(item.id)}
                    className={`relative w-full text-left p-3.5 rounded-xl border transition-colors cursor-pointer ${
                      selected
                        ? 'border-[var(--accent-3)] bg-[color-mix(in_srgb,var(--accent-3)_12%,transparent)]'
                        : 'border-[var(--hairline)] bg-[var(--surface-soft)] hover:border-[var(--hairline-strong)]'
                    }`}
                  >
                    {selected && (
                      <motion.div
                        layoutId="trans-active"
                        transition={SPRING_SNAPPY}
                        className="absolute left-0 top-2.5 bottom-2.5 w-1 rounded-r-full bg-[var(--accent-3)]"
                      />
                    )}
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-sm text-[var(--text)]">{item.name}</span>
                      <span className="mono text-[10px] px-2 py-0.5 rounded-full bg-[var(--surface)] border border-[var(--hairline)] text-[var(--accent-3)]">
                        {item.tag}
                      </span>
                    </div>
                    <p className="text-xs text-[var(--text-2)] mt-1 leading-relaxed">{item.desc}</p>
                  </button>
                );
              })}
            </div>
          </SpotlightCard>
        </div>
      </section>

      {/* 15 Pure Rust Crates Workspace Map with Filter Pills */}
      <RevealSection className="space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
          <div>
            <span className="mono text-[11px] font-semibold tracking-[0.16em] text-[var(--good)] uppercase">
              RUST 1.96 · EDITION 2024 WORKSPACE
            </span>
            <h2 className="text-2xl sm:text-3xl font-bold tracking-tight mt-1 flex items-center gap-2.5">
              <span>15 个解耦内核 Crates</span>
              <Boxes className="w-5 h-5 text-[var(--text-3)] hidden sm:inline" />
            </h2>
          </div>

          <div className="inline-flex p-1 rounded-xl kanso-glass self-start">
            {crateGroups.map((g) => (
              <button
                key={g.id}
                type="button"
                onClick={() => setCrateFilter(g.id)}
                className={`relative px-3 py-1 rounded-lg text-xs font-semibold cursor-pointer border-0 bg-transparent transition-colors ${
                  crateFilter === g.id ? 'text-white' : 'text-[var(--text-2)] hover:text-[var(--text)]'
                }`}
              >
                {crateFilter === g.id && (
                  <motion.span
                    layoutId="crate-filter-pill"
                    transition={SPRING_SNAPPY}
                    className="absolute inset-0 rounded-lg bg-[var(--accent)]"
                  />
                )}
                <span className="relative z-10">{g.label}</span>
              </button>
            ))}
          </div>
        </div>

        <motion.div layout className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3.5">
          <AnimatePresence mode="popLayout">
            {filteredCrates.map((crate) => (
              <motion.div
                key={crate.name}
                layout
                initial={{ opacity: 0, scale: 0.96, y: 12 }}
                animate={{ opacity: 1, scale: 1, y: 0 }}
                exit={{ opacity: 0, scale: 0.95 }}
                transition={{ duration: 0.28, ease: MOTION_EASE }}
              >
                <SpotlightCard className="p-4.5 h-full">
                  <div className="flex items-center justify-between gap-2 mb-2">
                    <div className="flex items-center gap-2">
                      <Cpu className="w-3.5 h-3.5 text-[var(--accent)]" />
                      <span className="mono text-sm font-semibold text-[var(--text)]">{crate.name}</span>
                    </div>
                    <span className="mono text-[10px] px-2 py-0.5 rounded-md bg-[var(--surface-soft)] text-[var(--text-3)] border border-[var(--hairline)]">
                      {crate.badge}
                    </span>
                  </div>
                  <p className="text-xs text-[var(--text-2)] leading-relaxed">{crate.role}</p>
                </SpotlightCard>
              </motion.div>
            ))}
          </AnimatePresence>
        </motion.div>
      </RevealSection>

      {/* Bencho.dev Tactile Expandable Security Guardrails */}
      <RevealSection className="space-y-5">
        <div className="flex items-center gap-2.5">
          <ShieldAlert className="w-5 h-5 text-[var(--good)]" />
          <h2 className="text-2xl font-bold tracking-tight">不为便利妥协的工程底线</h2>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 items-start gap-3.5">
          {GUARDRAILS.map((g, idx) => {
            const isOpen = openGuardrail === idx;
            return (
              <motion.div
                key={g.title}
                layout
                transition={SPRING_SNAPPY}
                className="kanso-glass rounded-2xl overflow-hidden border border-[var(--hairline)] hover:border-[var(--hairline-strong)] transition-colors"
              >
                <button
                  type="button"
                  onClick={() => setOpenGuardrail(isOpen ? -1 : idx)}
                  className="w-full p-4.5 flex items-center justify-between gap-3 text-left cursor-pointer bg-transparent border-0"
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <CheckCircle2 className="w-4.5 h-4.5 text-[var(--good)] shrink-0" />
                    <div className="min-w-0">
                      <div className="text-sm font-semibold text-[var(--text)] truncate">{g.title}</div>
                      <span className="mono text-[10px] text-[var(--text-3)] tracking-wider">{g.tag}</span>
                    </div>
                  </div>
                  <motion.span
                    animate={{ rotate: isOpen ? 180 : 0 }}
                    transition={SPRING_SNAPPY}
                    className="text-[var(--text-3)] shrink-0"
                  >
                    <ChevronDown className="w-4 h-4" />
                  </motion.span>
                </button>
                <AnimatePresence initial={false}>
                  {isOpen && (
                    <motion.div
                      initial={{ height: 0, opacity: 0 }}
                      animate={{ height: 'auto', opacity: 1 }}
                      exit={{ height: 0, opacity: 0 }}
                      transition={{ duration: 0.28, ease: MOTION_EASE }}
                      className="overflow-hidden"
                    >
                      <div className="px-4.5 pb-4.5 pt-0 text-xs text-[var(--text-2)] leading-relaxed border-t border-[var(--hairline)]/60">
                        <p className="pt-3 m-0">{g.detail}</p>
                      </div>
                    </motion.div>
                  )}
                </AnimatePresence>
              </motion.div>
            );
          })}
        </div>
      </RevealSection>
    </div>
  );
};
