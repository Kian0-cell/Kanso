import React, { useEffect, useMemo, useState } from 'react';
import { AnimatePresence, motion } from 'motion/react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  Activity,
  ArrowDownRight,
  ChevronRight,
  Gauge,
  Globe,
  Pause,
  Play,
  Radio,
  Shield,
  Zap,
} from 'lucide-react';
import {
  BAR_DATASETS,
  THROUGHPUT_SERIES,
  TRAFFIC_RING_DATA,
  type ProxyMode,
  type TimeWindow,
} from '../data/kansoData';
import {
  BenchoSwitch,
  MOTION_EASE,
  NumberTicker,
  RevealSection,
  SPRING_SNAPPY,
  SpotlightCard,
} from './primitives/MotionPrimitives';

const MODE_META: Record<
  ProxyMode,
  {
    label: string;
    en: string;
    exitIp: string;
    ispTag: string;
    latency: number;
    peakDownMbps: number;
    peakUpMbps: number;
    rssMb: number;
    activeConns: number;
  }
> = {
  rule: {
    label: '规则分流',
    en: 'Rule · XORULE',
    exitIp: '203.0.113.42 · JP-Tokyo',
    ispTag: '家庭宽带 · 原生',
    latency: 28,
    peakDownMbps: 212.9,
    peakUpMbps: 99.3,
    rssMb: 18.4,
    activeConns: 64,
  },
  global: {
    label: '全局隧道',
    en: 'Global · Force Proxy',
    exitIp: '198.51.100.88 · SG-Edge',
    ispTag: '商宽 · 低抖动',
    latency: 38,
    peakDownMbps: 348.6,
    peakUpMbps: 126.4,
    rssMb: 21.2,
    activeConns: 92,
  },
  direct: {
    label: '直连放行',
    en: 'Direct · NIC Bypass',
    exitIp: 'Local NIC · Direct',
    ispTag: '本地宽带直出',
    latency: 6,
    peakDownMbps: 892.5,
    peakUpMbps: 268.0,
    rssMb: 14.1,
    activeConns: 41,
  },
};

interface ProcessRow {
  id: string;
  name: string;
  target: string;
  rule: string;
  node: string;
  category: 'proxy' | 'direct';
  share: number;
  rx: string;
  grade: string;
  timing: { dns: string; route: string; tls: string; ttfb: string };
}

const PROCESS_ROWS: ProcessRow[] = [
  {
    id: 'p1',
    name: 'chrome.exe',
    target: 'rr4---sn.googlevideo.com:443',
    rule: 'DOMAIN-SUFFIX:googlevideo.com',
    node: 'JP-Tokyo-01',
    category: 'proxy',
    share: 46,
    rx: '1.82 GB',
    grade: '优',
    timing: { dns: '0.6 ms', route: '34 µs', tls: '13.4 ms', ttfb: '28 ms' },
  },
  {
    id: 'p2',
    name: 'Antigravity.exe',
    target: 'api.github.com:443',
    rule: 'PROCESS-NAME:Antigravity.exe',
    node: 'JP-Tokyo-01',
    category: 'proxy',
    share: 27,
    rx: '964 MB',
    grade: '优',
    timing: { dns: '0.4 ms', route: '29 µs', tls: '12.1 ms', ttfb: '25 ms' },
  },
  {
    id: 'p3',
    name: 'YouTube (iOS)',
    target: 'youtubei.googleapis.com:443',
    rule: 'SNI-SNIFF · H2 Fallback',
    node: 'SG-Edge-02',
    category: 'proxy',
    share: 15,
    rx: '618 MB',
    grade: '优',
    timing: { dns: '0.2 ms (Fake-IP)', route: '41 µs', tls: '16.2 ms', ttfb: '35 ms' },
  },
  {
    id: 'p4',
    name: 'Weixin.exe',
    target: 'szshort.weixin.qq.com:443',
    rule: 'GEOIP:CN · DIRECT',
    node: 'DIRECT',
    category: 'direct',
    share: 12,
    rx: '412 MB',
    grade: '优',
    timing: { dns: '1.1 ms', route: '22 µs', tls: '4.8 ms', ttfb: '9 ms' },
  },
];

const REGION_BENCH = [
  { region: 'JP · Tokyo Edge', proto: 'VLESS + REALITY + XHTTP', p50: 28, p95: 36, color: '#34d399', grade: '优' },
  { region: 'SG · Equinix', proto: 'SS-2022 + ECH', p50: 38, p95: 49, color: '#7480ff', grade: '优' },
  { region: 'US · San Jose', proto: 'Hysteria2 + Salamander', p50: 118, p95: 138, color: '#38bdf8', grade: '良' },
  { region: 'DE · Frankfurt', proto: 'VLESS + Vision + MLKEM', p50: 154, p95: 176, color: '#fbbf24', grade: '良' },
];

/**
 * EvilCharts Custom Glass Tooltip
 */
const EvilChartTooltip: React.FC<{
  active?: boolean;
  payload?: { name: string; value: number; color: string }[];
  label?: string;
  unit: string;
}> = ({ active, payload, label, unit }) => {
  if (!active || !payload || !payload.length) return null;
  return (
    <div className="kanso-glass rounded-xl px-3.5 py-2.5 text-xs shadow-2xl border border-[var(--hairline-strong)]">
      <div className="mono text-[11px] text-[var(--text-3)] mb-1.5 font-semibold">{label}</div>
      <div className="space-y-1">
        {payload.map((entry, idx) => (
          <div key={idx} className="flex items-center justify-between gap-4">
            <span className="flex items-center gap-1.5 text-[var(--text-2)]">
              <span className="w-2 h-2 rounded-[3px]" style={{ backgroundColor: entry.color }} />
              {entry.name}
            </span>
            <span className="mono font-semibold text-[var(--text)]">
              {entry.value} {unit}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
};

/**
 * Inline Mini Sparkline for BoardUI KPI Cards
 */
const KpiSparkline: React.FC<{ points: number[]; color: string }> = ({ points, color }) => {
  const max = Math.max(...points, 1);
  const min = Math.min(...points, 0);
  const range = Math.max(max - min, 1);
  const coords = points
    .map((v, i) => {
      const x = (i / Math.max(points.length - 1, 1)) * 84;
      const y = 22 - ((v - min) / range) * 18;
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(' ');
  return (
    <svg viewBox="0 0 84 24" className="w-20 h-6 overflow-visible shrink-0" aria-hidden="true">
      <polyline
        fill="none"
        stroke={color}
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
        points={coords}
      />
    </svg>
  );
};

/**
 * EvilCharts Segmented Neon Glow Donut
 */
const EvilTrafficDonut: React.FC<{ mode: ProxyMode }> = ({ mode }) => {
  const segments = TRAFFIC_RING_DATA[mode];
  const [hoveredId, setHoveredId] = useState<string | null>(null);

  const radius = 64;
  const circumference = 2 * Math.PI * radius;
  const gap = 8;

  const computed = useMemo(() => {
    let acc = 0;
    return segments.map((seg) => {
      const length = Math.max(0, (seg.value / 100) * circumference - gap);
      const offset = -acc;
      acc += (seg.value / 100) * circumference;
      return { ...seg, length, offset };
    });
  }, [segments, circumference]);

  const activeSeg = segments.find((s) => s.id === hoveredId) ?? segments[0];

  return (
    <div className="flex flex-col sm:flex-row items-center gap-6 h-full">
      <div className="relative w-44 h-44 shrink-0 flex items-center justify-center">
        <svg viewBox="0 0 160 160" className="w-full h-full -rotate-90 overflow-visible">
          <defs>
            <filter id="evil-donut-glow" x="-30%" y="-30%" width="160%" height="160%">
              <feGaussianBlur stdDeviation="3.2" result="blur" />
              <feMerge>
                <feMergeNode in="blur" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
          </defs>
          <circle
            cx="80"
            cy="80"
            r="49"
            fill="none"
            stroke="var(--hairline)"
            strokeDasharray="3 4"
            strokeWidth="1"
          />
          <circle cx="80" cy="80" r={radius} fill="none" stroke="var(--surface-soft)" strokeWidth="12" />
          {computed.map((seg) => {
            const isDim = hoveredId !== null && hoveredId !== seg.id;
            return (
              <motion.circle
                key={`${mode}-${seg.id}`}
                cx="80"
                cy="80"
                r={radius}
                fill="none"
                stroke={seg.color}
                strokeWidth={hoveredId === seg.id ? 14 : 12}
                strokeLinecap="round"
                filter="url(#evil-donut-glow)"
                initial={{ strokeDasharray: `0 ${circumference}` }}
                animate={{
                  strokeDasharray: `${seg.length} ${circumference}`,
                  strokeDashoffset: seg.offset,
                  opacity: isDim ? 0.28 : 1,
                }}
                transition={{ duration: 0.65, ease: MOTION_EASE }}
                onMouseEnter={() => setHoveredId(seg.id)}
                onMouseLeave={() => setHoveredId(null)}
                className="cursor-pointer"
              />
            );
          })}
        </svg>

        <div className="absolute inset-0 flex flex-col items-center justify-center text-center pointer-events-none px-4">
          <AnimatePresence mode="wait">
            <motion.div
              key={`${mode}-${activeSeg.id}`}
              initial={{ opacity: 0, scale: 0.88 }}
              animate={{ opacity: 1, scale: 1 }}
              exit={{ opacity: 0, scale: 0.9 }}
              transition={{ duration: 0.2 }}
            >
              <div className="mono text-2xl font-bold tracking-tight" style={{ color: activeSeg.color }}>
                {activeSeg.value}%
              </div>
              <div className="text-[11px] font-medium text-[var(--text-2)]">{activeSeg.name}</div>
            </motion.div>
          </AnimatePresence>
        </div>
      </div>

      <div className="flex-1 w-full space-y-2">
        {segments.map((seg) => {
          const highlighted = hoveredId === seg.id;
          return (
            <div
              key={seg.id}
              onMouseEnter={() => setHoveredId(seg.id)}
              onMouseLeave={() => setHoveredId(null)}
              className={`flex items-center justify-between gap-3 px-3 py-2 rounded-xl border transition-all cursor-pointer ${
                highlighted
                  ? 'bg-[var(--surface-hover)] border-[var(--hairline-strong)] translate-x-0.5'
                  : 'bg-[var(--surface-soft)]/50 border-transparent hover:border-[var(--hairline)]'
              }`}
            >
              <div className="flex items-center gap-2.5 min-w-0">
                <span
                  className="w-2.5 h-2.5 rounded-[3px] shrink-0"
                  style={{
                    backgroundColor: seg.color,
                    boxShadow: highlighted ? `0 0 10px ${seg.color}` : 'none',
                  }}
                />
                <div className="min-w-0">
                  <div className="text-xs font-semibold text-[var(--text)]">{seg.name}</div>
                  <div className="text-[10.5px] text-[var(--text-3)] truncate">{seg.desc}</div>
                </div>
              </div>
              <span className="mono text-xs font-semibold text-[var(--text)]">{seg.value}%</span>
            </div>
          );
        })}
      </div>
    </div>
  );
};

export const WorkbenchView: React.FC = () => {
  const [mode, setMode] = useState<ProxyMode>('rule');
  const [chartType, setChartType] = useState<'bar' | 'area'>('bar');
  const [timeWindow, setTimeWindow] = useState<TimeWindow>('24H');
  const [tunEnabled, setTunEnabled] = useState(true);
  const [pqEnabled, setPqEnabled] = useState(true);
  const [sniffEnabled, setSniffEnabled] = useState(true);
  const [isLive, setIsLive] = useState(true);
  const [liveTick, setLiveTick] = useState(0);
  const [connFilter, setConnFilter] = useState<'all' | 'proxy' | 'direct'>('all');
  const [expandedRow, setExpandedRow] = useState<string>('p1');

  useEffect(() => {
    if (!isLive) return;
    const id = window.setInterval(() => setLiveTick((t) => t + 1), 1600);
    return () => window.clearInterval(id);
  }, [isLive]);

  const meta = MODE_META[mode];
  const jitter = isLive ? Math.sin(liveTick * 1.1) * 4.5 : 0;
  const liveDown = Math.max(12, +(meta.peakDownMbps + jitter * 1.8).toFixed(1));
  const liveRtt = Math.max(4, Math.round((pqEnabled ? meta.latency : meta.latency + 3) + Math.cos(liveTick) * 1.5));
  const liveConns = Math.max(8, meta.activeConns + Math.round(Math.sin(liveTick * 0.9) * 3));

  const barData = BAR_DATASETS[timeWindow];
  const areaData = useMemo(() => {
    const base = THROUGHPUT_SERIES[mode];
    if (!isLive || liveTick === 0) return base;
    return base.map((pt, idx) => ({
      ...pt,
      rx: +(pt.rx + Math.sin(liveTick + idx * 0.7) * 8.4).toFixed(1),
      tx: +(pt.tx + Math.cos(liveTick + idx * 0.6) * 3.8).toFixed(1),
    }));
  }, [mode, isLive, liveTick]);

  const barUnit = timeWindow === '24H' ? 'MB' : 'GB';
  const filteredRows = PROCESS_ROWS.filter((r) => connFilter === 'all' || r.category === connFilter);

  return (
    <div className="space-y-8 pb-16">
      {/* BoardUI Top Studio Header & Mode Switcher */}
      <motion.section
        initial={{ opacity: 0, y: 16 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.45, ease: MOTION_EASE }}
        className="flex flex-col lg:flex-row lg:items-end justify-between gap-5"
      >
        <div className="space-y-2">
          <div className="inline-flex items-center gap-2 mono text-[11px] font-semibold tracking-[0.16em] text-[var(--good)] uppercase">
            <span className="relative flex h-2 w-2">
              {isLive && (
                <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-[var(--good)] opacity-75" />
              )}
              <span className="relative inline-flex rounded-full h-2 w-2 bg-[var(--good)]" />
            </span>
            <span>BOARDUI · EVILCHARTS · REALTIME TELEMETRY CONSOLE</span>
          </div>
          <h1 className="text-3xl sm:text-5xl font-bold tracking-[-0.035em]">Xo 内核遥测工作台</h1>
          <p className="text-sm text-[var(--text-2)] max-w-2xl">
            实时体验 Kanso 仪表盘交互架构：切换分流模式、开启/暂停实时遥测流，查看 EvilCharts
            霓虹柱图/波形曲线，以及点击连接行展开 <code>X-Ray</code> 分阶段耗时剖析。
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {/* Live Stream Toggle */}
          <motion.button
            type="button"
            whileTap={{ scale: 0.94 }}
            onClick={() => setIsLive((v) => !v)}
            className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-xl text-xs font-semibold border cursor-pointer transition-colors ${
              isLive
                ? 'bg-[color-mix(in_srgb,var(--good)_15%,transparent)] border-[var(--good)]/40 text-[var(--good)]'
                : 'bg-[var(--surface)] border-[var(--hairline-strong)] text-[var(--text-2)]'
            }`}
          >
            {isLive ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
            <span>{isLive ? '实时遥测中' : '已暂停'}</span>
          </motion.button>

          {/* Mode Segmented Pill */}
          <div className="inline-flex p-1 rounded-2xl kanso-glass">
            {(['rule', 'global', 'direct'] as const).map((m) => {
              const active = mode === m;
              return (
                <button
                  key={m}
                  type="button"
                  onClick={() => setMode(m)}
                  className={`relative px-4 py-1.5 rounded-xl text-xs font-semibold cursor-pointer border-0 bg-transparent transition-colors ${
                    active ? 'text-white' : 'text-[var(--text-2)] hover:text-[var(--text)]'
                  }`}
                >
                  {active && (
                    <motion.span
                      layoutId="workbench-mode-pill"
                      transition={SPRING_SNAPPY}
                      className="absolute inset-0 rounded-xl bg-[var(--accent)] shadow-md"
                    />
                  )}
                  <span className="relative z-10">{MODE_META[m].label}</span>
                </button>
              );
            })}
          </div>
        </div>
      </motion.section>

      {/* Bencho.dev Live Control Bar */}
      <SpotlightCard className="p-4 sm:px-6 flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-3">
          <div className="inline-flex items-center gap-2 px-3 py-1.5 rounded-xl bg-[var(--surface-soft)] border border-[var(--hairline)]">
            <Globe className="w-3.5 h-3.5 text-[var(--accent)]" />
            <span className="mono text-xs font-semibold text-[var(--text)]">{meta.exitIp}</span>
          </div>
          <AnimatePresence mode="wait">
            <motion.span
              key={meta.ispTag}
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -6 }}
              transition={{ duration: 0.22 }}
              className="mono text-[11px] px-2.5 py-1 rounded-full bg-[color-mix(in_srgb,var(--good)_14%,transparent)] text-[var(--good)] font-medium"
            >
              {meta.ispTag}
            </motion.span>
          </AnimatePresence>
        </div>

        <div className="flex flex-wrap items-center gap-5">
          <BenchoSwitch checked={tunEnabled} onChange={setTunEnabled} label="Wintun + WFP" accentColor="var(--good)" />
          <BenchoSwitch checked={pqEnabled} onChange={setPqEnabled} label="MLKEM768" accentColor="var(--accent)" />
          <BenchoSwitch checked={sniffEnabled} onChange={setSniffEnabled} label="SNI 嗅探" accentColor="var(--accent-3)" />
        </div>
      </SpotlightCard>

      {/* BoardUI 4-Col KPI Cards with Inline Sparklines */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <SpotlightCard topAccent="var(--accent)" className="p-5">
          <div className="flex items-center justify-between text-[var(--text-3)] mb-2">
            <span className="text-xs font-medium">实时下行速率</span>
            <ArrowDownRight className="w-4 h-4 text-[var(--accent)]" />
          </div>
          <div className="flex items-end justify-between gap-2">
            <div className="text-2xl sm:text-[26px] font-bold tracking-tight">
              <NumberTicker value={liveDown} decimals={1} suffix=" Mbps" />
            </div>
            <KpiSparkline points={areaData.map((d) => d.rx)} color="var(--accent)" />
          </div>
          <div className="mono text-[11px] text-[var(--text-3)] mt-2">
            {tunEnabled ? 'TUN 2 MB BDP · 零丢包' : 'Mixed 7890 入站'}
          </div>
        </SpotlightCard>

        <SpotlightCard topAccent="var(--good)" className="p-5">
          <div className="flex items-center justify-between text-[var(--text-3)] mb-2">
            <span className="text-xs font-medium">实测 TCP 延迟</span>
            <Gauge className="w-4 h-4 text-[var(--good)]" />
          </div>
          <div className="flex items-end justify-between gap-2">
            <div className="text-2xl sm:text-[26px] font-bold tracking-tight text-[var(--good)]">
              <NumberTicker value={liveRtt} suffix=" ms" />
            </div>
            <KpiSparkline points={areaData.map((d) => d.latency)} color="var(--good)" />
          </div>
          <div className="mono text-[11px] text-[var(--text-3)] mt-2">评级: 优 · Happy Eyeballs</div>
        </SpotlightCard>

        <SpotlightCard topAccent="var(--accent-3)" className="p-5">
          <div className="flex items-center justify-between text-[var(--text-3)] mb-2">
            <span className="text-xs font-medium">活跃并发流</span>
            <Radio className="w-4 h-4 text-[var(--accent-3)]" />
          </div>
          <div className="flex items-end justify-between gap-2">
            <div className="text-2xl sm:text-[26px] font-bold tracking-tight">
              <NumberTicker value={liveConns} />
            </div>
            <span className="mono text-[10.5px] px-2 py-0.5 rounded-md bg-[var(--surface-soft)] text-[var(--accent-3)]">
              {sniffEnabled ? 'SNI ON' : 'RAW IP'}
            </span>
          </div>
          <div className="mono text-[11px] text-[var(--text-3)] mt-2">Full-Cone UDP NAT + H2</div>
        </SpotlightCard>

        <SpotlightCard topAccent="var(--warn)" className="p-5">
          <div className="flex items-center justify-between text-[var(--text-3)] mb-2">
            <span className="text-xs font-medium">Rust 内核内存</span>
            <Shield className="w-4 h-4 text-[var(--warn)]" />
          </div>
          <div className="flex items-end justify-between gap-2">
            <div className="text-2xl sm:text-[26px] font-bold tracking-tight">
              <NumberTicker value={meta.rssMb} decimals={1} suffix=" MB" />
            </div>
            <span className="mono text-[10.5px] px-2 py-0.5 rounded-md bg-[color-mix(in_srgb,var(--good)_15%,transparent)] text-[var(--good)]">
              0 GC
            </span>
          </div>
          <div className="mono text-[11px] text-[var(--text-3)] mt-2">只读 XORULE mmap</div>
        </SpotlightCard>
      </div>

      {/* EvilCharts Primary Row: Dual-Mode Hero Chart + Segmented Glow Donut */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <SpotlightCard beam topAccent="var(--accent)" className="p-6 lg:col-span-7">
          <div className="flex flex-wrap items-center justify-between gap-3 mb-5">
            <div>
              <div className="flex items-center gap-2">
                <Activity className="w-4 h-4 text-[var(--accent)]" />
                <h2 className="text-base font-semibold tracking-tight">
                  {chartType === 'bar' ? 'EvilCharts · 斜纹霓虹柱图' : 'EvilCharts · 实时速率辉光曲线'}
                </h2>
              </div>
              <p className="text-xs text-[var(--text-3)] mt-0.5">
                {chartType === 'bar'
                  ? '45° 对角纹理填充 · 精准分桶统计（十进制 GB / Mbps）'
                  : '双通道 Rx/Tx 渐变面积图 · 随顶部模式与实时心跳联动'}
              </p>
            </div>

            <div className="flex items-center gap-2">
              {/* Bar vs Area Toggle */}
              <div className="inline-flex p-0.5 rounded-xl bg-[var(--surface-soft)] border border-[var(--hairline)]">
                {(
                  [
                    { id: 'bar', label: '柱图' },
                    { id: 'area', label: '曲线' },
                  ] as const
                ).map((t) => (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => setChartType(t.id)}
                    className={`relative px-2.5 py-1 rounded-lg text-[11px] font-semibold cursor-pointer border-0 bg-transparent transition-colors ${
                      chartType === t.id ? 'text-white' : 'text-[var(--text-2)]'
                    }`}
                  >
                    {chartType === t.id && (
                      <motion.span
                        layoutId="evil-chart-kind"
                        transition={SPRING_SNAPPY}
                        className="absolute inset-0 rounded-lg bg-[var(--accent)]"
                      />
                    )}
                    <span className="relative z-10">{t.label}</span>
                  </button>
                ))}
              </div>

              {chartType === 'bar' && (
                <div className="inline-flex p-0.5 rounded-xl bg-[var(--surface-soft)] border border-[var(--hairline)]">
                  {(['24H', '7D', '30D'] as const).map((tw) => (
                    <button
                      key={tw}
                      type="button"
                      onClick={() => setTimeWindow(tw)}
                      className={`relative px-2.5 py-1 rounded-lg mono text-[11px] font-semibold cursor-pointer border-0 bg-transparent transition-colors ${
                        timeWindow === tw ? 'text-white' : 'text-[var(--text-2)] hover:text-[var(--text)]'
                      }`}
                    >
                      {timeWindow === tw && (
                        <motion.span
                          layoutId="evil-bar-window"
                          transition={SPRING_SNAPPY}
                          className="absolute inset-0 rounded-lg bg-[var(--accent)]"
                        />
                      )}
                      <span className="relative z-10">{tw}</span>
                    </button>
                  ))}
                </div>
              )}
            </div>
          </div>

          <AnimatePresence mode="wait">
            <motion.div
              key={`${chartType}-${timeWindow}-${mode}`}
              initial={{ opacity: 0, y: 8 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -6 }}
              transition={{ duration: 0.25, ease: MOTION_EASE }}
              className="h-[265px] w-full"
            >
              <ResponsiveContainer width="100%" height="100%">
                {chartType === 'bar' ? (
                  <BarChart data={barData} margin={{ top: 8, right: 6, left: -18, bottom: 0 }} barGap={6}>
                    <defs>
                      <pattern id="hatch-dl" patternUnits="userSpaceOnUse" width="8" height="8" patternTransform="rotate(45)">
                        <rect width="8" height="8" fill="rgba(116,128,255,0.22)" />
                        <line x1="0" y1="0" x2="0" y2="8" stroke="#7480ff" strokeWidth="3.2" />
                      </pattern>
                      <pattern id="hatch-ul" patternUnits="userSpaceOnUse" width="8" height="8" patternTransform="rotate(45)">
                        <rect width="8" height="8" fill="rgba(52,211,153,0.18)" />
                        <line x1="0" y1="0" x2="0" y2="8" stroke="#34d399" strokeWidth="3.2" />
                      </pattern>
                    </defs>
                    <CartesianGrid strokeDasharray="3 5" vertical={false} stroke="var(--hairline)" />
                    <XAxis
                      dataKey="label"
                      axisLine={false}
                      tickLine={false}
                      tick={{ fill: 'var(--text-3)', fontSize: 11, fontFamily: 'ui-monospace, monospace' }}
                    />
                    <YAxis
                      axisLine={false}
                      tickLine={false}
                      tick={{ fill: 'var(--text-3)', fontSize: 11, fontFamily: 'ui-monospace, monospace' }}
                    />
                    <Tooltip
                      cursor={{ fill: 'rgba(116,128,255,0.08)', radius: 8 }}
                      content={<EvilChartTooltip unit={barUnit} />}
                    />
                    <Bar
                      dataKey="download"
                      name="下载流量"
                      fill="url(#hatch-dl)"
                      stroke="#7480ff"
                      strokeWidth={1.2}
                      radius={[7, 7, 2, 2]}
                      maxBarSize={26}
                    />
                    <Bar
                      dataKey="upload"
                      name="上传流量"
                      fill="url(#hatch-ul)"
                      stroke="#34d399"
                      strokeWidth={1.2}
                      radius={[7, 7, 2, 2]}
                      maxBarSize={26}
                    />
                  </BarChart>
                ) : (
                  <AreaChart data={areaData} margin={{ top: 8, right: 6, left: -18, bottom: 0 }}>
                    <defs>
                      <linearGradient id="evil-rx-grad" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stopColor="#7480ff" stopOpacity={0.44} />
                        <stop offset="100%" stopColor="#7480ff" stopOpacity={0.02} />
                      </linearGradient>
                      <linearGradient id="evil-tx-grad" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stopColor="#34d399" stopOpacity={0.36} />
                        <stop offset="100%" stopColor="#34d399" stopOpacity={0.02} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="3 5" vertical={false} stroke="var(--hairline)" />
                    <XAxis
                      dataKey="t"
                      axisLine={false}
                      tickLine={false}
                      tick={{ fill: 'var(--text-3)', fontSize: 11, fontFamily: 'ui-monospace, monospace' }}
                    />
                    <YAxis
                      axisLine={false}
                      tickLine={false}
                      tick={{ fill: 'var(--text-3)', fontSize: 11, fontFamily: 'ui-monospace, monospace' }}
                    />
                    <Tooltip content={<EvilChartTooltip unit="Mbps" />} />
                    <Area
                      type="monotone"
                      dataKey="rx"
                      name="下行吞吐"
                      stroke="#7480ff"
                      strokeWidth={2.4}
                      fill="url(#evil-rx-grad)"
                      activeDot={{ r: 5, fill: '#7480ff', stroke: '#fff', strokeWidth: 2 }}
                    />
                    <Area
                      type="monotone"
                      dataKey="tx"
                      name="上行吞吐"
                      stroke="#34d399"
                      strokeWidth={2.2}
                      fill="url(#evil-tx-grad)"
                      activeDot={{ r: 5, fill: '#34d399', stroke: '#fff', strokeWidth: 2 }}
                    />
                  </AreaChart>
                )}
              </ResponsiveContainer>
            </motion.div>
          </AnimatePresence>
        </SpotlightCard>

        {/* Segmented Neon Donut */}
        <SpotlightCard topAccent="var(--good)" className="p-6 lg:col-span-5 flex flex-col">
          <div className="mb-4">
            <h2 className="text-base font-semibold tracking-tight">流量构成 · 分段辉光环</h2>
            <p className="text-xs text-[var(--text-3)] mt-0.5">悬停圆弧或图例高亮对应出口分类</p>
          </div>
          <div className="flex-1 flex items-center">
            <EvilTrafficDonut mode={mode} />
          </div>
        </SpotlightCard>
      </div>

      {/* BoardUI Bottom Row: Interactive Connection Stream + Regional Latency Benchmarks */}
      <RevealSection className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Interactive Process & X-Ray Inspector Table */}
        <SpotlightCard topAccent="var(--accent-3)" className="p-6 lg:col-span-7 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold tracking-tight">实时连接与 X-Ray 分阶段剖析</h2>
              <p className="text-xs text-[var(--text-3)] mt-0.5">
                点击任意进程行展开 DNS → 规则求值 → TLS → TTFB 全链路耗时
              </p>
            </div>
            <div className="inline-flex p-0.5 rounded-xl bg-[var(--surface-soft)] border border-[var(--hairline)]">
              {(
                [
                  { id: 'all', label: '全部' },
                  { id: 'proxy', label: '代理' },
                  { id: 'direct', label: '直连' },
                ] as const
              ).map((f) => (
                <button
                  key={f.id}
                  type="button"
                  onClick={() => setConnFilter(f.id)}
                  className={`relative px-3 py-1 rounded-lg text-[11px] font-semibold cursor-pointer border-0 bg-transparent transition-colors ${
                    connFilter === f.id ? 'text-white' : 'text-[var(--text-2)]'
                  }`}
                >
                  {connFilter === f.id && (
                    <motion.span
                      layoutId="conn-filter-pill"
                      transition={SPRING_SNAPPY}
                      className="absolute inset-0 rounded-lg bg-[var(--accent)]"
                    />
                  )}
                  <span className="relative z-10">{f.label}</span>
                </button>
              ))}
            </div>
          </div>

          <div className="space-y-2">
            {filteredRows.map((row) => {
              const isOpen = expandedRow === row.id;
              return (
                <div
                  key={row.id}
                  className="rounded-xl bg-[var(--surface-soft)]/70 border border-[var(--hairline)] overflow-hidden transition-colors hover:border-[var(--hairline-strong)]"
                >
                  <button
                    type="button"
                    onClick={() => setExpandedRow(isOpen ? '' : row.id)}
                    className="w-full px-4 py-3 flex items-center justify-between gap-3 text-left cursor-pointer bg-transparent border-0"
                  >
                    <div className="flex items-center gap-3 min-w-0">
                      <motion.span
                        animate={{ rotate: isOpen ? 90 : 0 }}
                        transition={SPRING_SNAPPY}
                        className="text-[var(--text-3)] shrink-0"
                      >
                        <ChevronRight className="w-4 h-4" />
                      </motion.span>
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <span className="mono text-xs font-semibold text-[var(--text)]">{row.name}</span>
                          <span className="mono text-[10px] px-1.5 py-0.5 rounded bg-[var(--surface)] text-[var(--accent)]">
                            {row.node}
                          </span>
                        </div>
                        <div className="mono text-[10.5px] text-[var(--text-3)] truncate mt-0.5">
                          {row.target} · {row.rule}
                        </div>
                      </div>
                    </div>
                    <div className="text-right shrink-0">
                      <div className="mono text-xs font-semibold text-[var(--text)]">{row.rx}</div>
                      <div className="text-[10px] text-[var(--good)]">评级 {row.grade}</div>
                    </div>
                  </button>

                  <AnimatePresence initial={false}>
                    {isOpen && (
                      <motion.div
                        initial={{ height: 0, opacity: 0 }}
                        animate={{ height: 'auto', opacity: 1 }}
                        exit={{ height: 0, opacity: 0 }}
                        transition={{ duration: 0.25, ease: MOTION_EASE }}
                        className="overflow-hidden border-t border-[var(--hairline)]/70"
                      >
                        <div className="px-4 py-3 grid grid-cols-2 sm:grid-cols-4 gap-2 bg-[var(--canvas)]/50">
                          {[
                            { k: 'DNS 解析', v: row.timing.dns, c: 'var(--accent-3)' },
                            { k: 'XORULE 求值', v: row.timing.route, c: 'var(--accent)' },
                            { k: 'PQ TLS 握手', v: row.timing.tls, c: 'var(--warn)' },
                            { k: '首字节 TTFB', v: row.timing.ttfb, c: 'var(--good)' },
                          ].map((st) => (
                            <div
                              key={st.k}
                              className="rounded-lg px-2.5 py-2 bg-[var(--surface-soft)] border border-[var(--hairline)]"
                            >
                              <div className="text-[10px] text-[var(--text-3)]">{st.k}</div>
                              <div className="mono text-xs font-semibold mt-0.5" style={{ color: st.c }}>
                                {st.v}
                              </div>
                            </div>
                          ))}
                        </div>
                      </motion.div>
                    )}
                  </AnimatePresence>
                </div>
              );
            })}
          </div>
        </SpotlightCard>

        {/* Regional Edge Latency Comparison */}
        <SpotlightCard topAccent="var(--accent)" className="p-6 lg:col-span-5 flex flex-col justify-between gap-5">
          <div>
            <div className="flex items-center gap-2">
              <Zap className="w-4 h-4 text-[var(--warn)]" />
              <h2 className="text-base font-semibold tracking-tight">多协议边缘节点延迟分布</h2>
            </div>
            <p className="text-xs text-[var(--text-3)] mt-0.5">
              P50 / P95 端到端握手与首包延迟基准（Happy Eyeballs + 0-RTT）
            </p>
          </div>

          <div className="space-y-4">
            {REGION_BENCH.map((item, idx) => (
              <div key={item.region} className="space-y-1.5">
                <div className="flex items-center justify-between text-xs">
                  <div>
                    <span className="font-semibold text-[var(--text)]">{item.region}</span>
                    <span className="mono text-[10px] text-[var(--text-3)] ml-2">{item.proto}</span>
                  </div>
                  <div className="mono text-xs font-semibold" style={{ color: item.color }}>
                    {item.p50} ms <span className="text-[10px] text-[var(--text-3)]">/ P95 {item.p95}</span>
                  </div>
                </div>
                <div className="h-2 rounded-full bg-[var(--surface-soft)] overflow-hidden">
                  <motion.div
                    initial={{ width: 0 }}
                    whileInView={{ width: `${Math.min(100, (item.p50 / 180) * 100)}%` }}
                    viewport={{ once: true }}
                    transition={{ duration: 0.8, delay: idx * 0.08, ease: MOTION_EASE }}
                    className="h-full rounded-full"
                    style={{
                      backgroundColor: item.color,
                      boxShadow: `0 0 12px ${item.color}`,
                    }}
                  />
                </div>
              </div>
            ))}
          </div>

          <div className="rounded-xl p-3.5 bg-[var(--surface-soft)] border border-[var(--hairline)] text-[11px] text-[var(--text-2)] leading-relaxed">
            注：网页工作台使用 Kanso 工程基准模拟流展示真实 UI 交互；本地桌面端与 iOS 端所有数据均来自 Rust <code>XoEngine</code> 实时计数器。
          </div>
        </SpotlightCard>
      </RevealSection>
    </div>
  );
};
