import React, { useEffect, useRef, useState } from 'react';
import {
  AnimatePresence,
  motion,
  useMotionTemplate,
  useMotionValue,
  useSpring,
} from 'motion/react';
import { Check, Copy } from 'lucide-react';
import type { PageId } from '../../data/kansoData';

/**
 * Transitions.dev-inspired spring & easing tokens
 */
export const MOTION_EASE = [0.22, 1, 0.36, 1] as const;
export const SPRING_SNAPPY = { type: 'spring' as const, stiffness: 430, damping: 32, mass: 0.72 };
export const SPRING_FLUID = { type: 'spring' as const, stiffness: 250, damping: 26, mass: 0.9 };
export const SPRING_BOUNCY = { type: 'spring' as const, stiffness: 360, damping: 22, mass: 0.7 };

/**
 * Transitions.dev — Per-View Signature Choreography
 * Every page has its own distinct spatial entrance & exit animation:
 *  - overview:     Cinematic Aperture Focus Zoom
 *  - workbench:    Tactical Dashboard Grid Rise + Horizontal Sweep
 *  - orb:          Radial Portal Bloom (centered scale + soft iris blur)
 *  - architecture: 3D Blueprint Unfold (subtle rotateX axial settle)
 *  - download:     Vault Precision Drop-in
 */
export const ViewTransitionStage: React.FC<{
  viewKey: PageId;
  direction: number;
  children: React.ReactNode;
}> = ({ viewKey, direction, children }) => {
  const dir = direction >= 0 ? 1 : -1;

  const variantsByPage: Record<
    PageId,
    {
      initial: Record<string, number | string>;
      animate: Record<string, number | string>;
      exit: Record<string, number | string>;
    }
  > = {
    overview: {
      initial: { opacity: 0, scale: 0.965, y: 18, filter: 'blur(8px)' },
      animate: { opacity: 1, scale: 1, y: 0, filter: 'blur(0px)' },
      exit: { opacity: 0, scale: 1.02, y: -14, filter: 'blur(6px)' },
    },
    workbench: {
      initial: { opacity: 0, x: dir * 42, y: 14, scale: 0.985, filter: 'blur(6px)' },
      animate: { opacity: 1, x: 0, y: 0, scale: 1, filter: 'blur(0px)' },
      exit: { opacity: 0, x: -dir * 28, y: -8, scale: 0.99, filter: 'blur(4px)' },
    },
    orb: {
      initial: { opacity: 0, scale: 0.91, filter: 'blur(12px)' },
      animate: { opacity: 1, scale: 1, filter: 'blur(0px)' },
      exit: { opacity: 0, scale: 0.94, filter: 'blur(8px)' },
    },
    architecture: {
      initial: { opacity: 0, y: 28, rotateX: 5, scale: 0.98, filter: 'blur(6px)' },
      animate: { opacity: 1, y: 0, rotateX: 0, scale: 1, filter: 'blur(0px)' },
      exit: { opacity: 0, y: -18, rotateX: -3, scale: 0.99, filter: 'blur(4px)' },
    },
    download: {
      initial: { opacity: 0, y: -24, scale: 0.975, filter: 'blur(7px)' },
      animate: { opacity: 1, y: 0, scale: 1, filter: 'blur(0px)' },
      exit: { opacity: 0, y: 18, scale: 0.985, filter: 'blur(5px)' },
    },
  };

  const v = variantsByPage[viewKey];

  return (
    <div style={{ perspective: 1400 }} className="w-full">
      <motion.div
        key={viewKey}
        initial={v.initial}
        animate={{
          ...v.animate,
          transition: { duration: 0.42, ease: MOTION_EASE },
        }}
        exit={{
          ...v.exit,
          transition: { duration: 0.2, ease: MOTION_EASE },
        }}
        className="w-full will-change-transform origin-top"
      >
        {children}
      </motion.div>
    </div>
  );
};

/**
 * Transitions.dev — Brief Floating Route HUD Pill on View Switch
 */
export const RouteTransitionHud: React.FC<{
  tick: number;
  label: string;
  en: string;
  shortcut: string;
}> = ({ tick, label, en, shortcut }) => {
  const [visible, setVisible] = useState(false);

  useEffect(() => {
    if (tick === 0) return;
    setVisible(true);
    const id = window.setTimeout(() => setVisible(false), 780);
    return () => window.clearTimeout(id);
  }, [tick]);

  return (
    <AnimatePresence>
      {visible && (
        <motion.div
          key={tick}
          initial={{ opacity: 0, y: -18, scale: 0.92, filter: 'blur(6px)' }}
          animate={{ opacity: 1, y: 0, scale: 1, filter: 'blur(0px)' }}
          exit={{ opacity: 0, y: -12, scale: 0.95, filter: 'blur(4px)' }}
          transition={SPRING_SNAPPY}
          className="fixed top-20 left-1/2 -translate-x-1/2 z-50 pointer-events-none"
        >
          <div className="kanso-glass rounded-full px-4 py-1.5 flex items-center gap-2.5 border border-[var(--hairline-strong)] shadow-2xl">
            <span className="mono text-[10px] font-bold px-1.5 py-0.5 rounded-md bg-[var(--accent)] text-white">
              0{shortcut}
            </span>
            <span className="text-xs font-semibold text-[var(--text)]">{label}</span>
            <span className="mono text-[10.5px] uppercase tracking-wider text-[var(--text-3)]">{en}</span>
          </div>
        </motion.div>
      )}
    </AnimatePresence>
  );
};

/**
 * OriginKit Masked Word/Line Kinetic Reveal
 */
export const SplitTextReveal: React.FC<{
  lines: string[];
  className?: string;
  accentLastLine?: boolean;
  delay?: number;
}> = ({ lines, className = '', accentLastLine = false, delay = 0.05 }) => {
  return (
    <span className={`inline-flex flex-col ${className}`}>
      {lines.map((line, i) => (
        <span key={i} className="overflow-hidden inline-block pb-1">
          <motion.span
            initial={{ y: '110%', opacity: 0, filter: 'blur(7px)' }}
            animate={{ y: '0%', opacity: 1, filter: 'blur(0px)' }}
            transition={{
              duration: 0.68,
              delay: delay + i * 0.11,
              ease: MOTION_EASE,
            }}
            className={
              accentLastLine && i === lines.length - 1
                ? 'inline-block bg-gradient-to-r from-[var(--text)] via-[var(--accent)] to-[var(--accent-2)] bg-clip-text text-transparent'
                : 'inline-block'
            }
          >
            {line}
          </motion.span>
        </span>
      ))}
    </span>
  );
};

/**
 * OriginKit Scroll-Triggered Staggered Section Reveal
 */
export const RevealSection: React.FC<{
  children: React.ReactNode;
  className?: string;
  delay?: number;
}> = ({ children, className = '', delay = 0 }) => (
  <motion.div
    initial={{ opacity: 0, y: 22, filter: 'blur(5px)' }}
    whileInView={{ opacity: 1, y: 0, filter: 'blur(0px)' }}
    viewport={{ once: true, amount: 0.12 }}
    transition={{ duration: 0.55, delay, ease: MOTION_EASE }}
    className={className}
  >
    {children}
  </motion.div>
);

/**
 * OriginKit Smoothly Interpolated NumberTicker (transitions from previous value -> next value without resetting to 0)
 */
export const NumberTicker: React.FC<{
  value: number;
  prefix?: string;
  suffix?: string;
  decimals?: number;
  className?: string;
}> = ({ value, prefix = '', suffix = '', decimals = 0, className = '' }) => {
  const prevRef = useRef(0);
  const [display, setDisplay] = useState(value);

  useEffect(() => {
    let raf = 0;
    const from = prevRef.current;
    const start = performance.now();
    const duration = 680;

    const tick = (now: number) => {
      const p = Math.min(1, (now - start) / duration);
      const eased = 1 - Math.pow(1 - p, 4);
      const next = from + (value - from) * eased;
      setDisplay(next);
      if (p < 1) {
        raf = requestAnimationFrame(tick);
      } else {
        prevRef.current = value;
      }
    };

    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [value]);

  return (
    <span className={`mono ${className}`}>
      {prefix}
      {decimals > 0 ? display.toFixed(decimals) : Math.round(display)}
      {suffix}
    </span>
  );
};

/**
 * Hover.dev Precision 1px Edge-Light Card (clean crisp border illumination, NO distracting wash-out blob)
 * + optional OriginKit orbiting BorderBeam + BoardUI luminous top hairline
 */
export const SpotlightCard: React.FC<{
  children: React.ReactNode;
  className?: string;
  beam?: boolean;
  topAccent?: string;
  onClick?: () => void;
}> = ({ children, className = '', beam = false, topAccent, onClick }) => {
  const mouseX = useMotionValue(-400);
  const mouseY = useMotionValue(-400);

  function handleMouseMove(e: React.MouseEvent<HTMLDivElement>) {
    const rect = e.currentTarget.getBoundingClientRect();
    mouseX.set(e.clientX - rect.left);
    mouseY.set(e.clientY - rect.top);
  }

  function handleMouseLeave() {
    mouseX.set(-400);
    mouseY.set(-400);
  }

  // Illuminates ONLY the 1.25px hairline perimeter near cursor — zero muddy surface wash
  const edgeRingBg = useMotionTemplate`radial-gradient(240px circle at ${mouseX}px ${mouseY}px, var(--edge-light), transparent 72%)`;

  return (
    <motion.div
      onMouseMove={handleMouseMove}
      onMouseLeave={handleMouseLeave}
      onClick={onClick}
      whileHover={{ y: -3 }}
      transition={SPRING_SNAPPY}
      className={`group relative rounded-[22px] kanso-glass overflow-hidden transition-colors duration-200 hover:border-[var(--hairline-strong)] ${
        beam ? 'border-beam-wrap' : ''
      } ${className}`}
    >
      {/* BoardUI Luminous Top Hairline */}
      {topAccent && (
        <div
          className="absolute inset-x-0 top-0 h-[2px] opacity-80 group-hover:opacity-100 transition-opacity"
          style={{
            background: `linear-gradient(90deg, transparent, ${topAccent}, transparent)`,
          }}
        />
      )}

      {/* Precision 1px Edge-Light perimeter tracking */}
      <motion.div
        className="kanso-edge-border opacity-0 group-hover:opacity-100 transition-opacity duration-300"
        style={{ background: edgeRingBg }}
        aria-hidden="true"
      />

      {/* OriginKit orbiting BorderBeam */}
      {beam && (
        <div className="border-beam-ring" aria-hidden="true">
          <div className="border-beam-spinner" />
        </div>
      )}

      <div className="relative z-10 h-full">{children}</div>
    </motion.div>
  );
};

/**
 * Hover.dev Kinetic Roll Label (twin-track vertical text roll on parent `.group` hover)
 */
export const KineticRollText: React.FC<{ text: string; className?: string }> = ({
  text,
  className = '',
}) => (
  <span className={`relative inline-flex overflow-hidden leading-[1.2] ${className}`}>
    <span className="inline-block transition-transform duration-300 ease-[cubic-bezier(0.22,1,0.36,1)] group-hover:-translate-y-[120%]">
      {text}
    </span>
    <span
      aria-hidden="true"
      className="absolute inset-0 inline-block translate-y-[120%] transition-transform duration-300 ease-[cubic-bezier(0.22,1,0.36,1)] group-hover:translate-y-0"
    >
      {text}
    </span>
  </span>
);

/**
 * Hover.dev Magnetic Pull Button with Crisp Tactile Press
 */
export const MagneticButton: React.FC<{
  children: React.ReactNode;
  className?: string;
  onClick?: () => void;
  href?: string;
  target?: string;
  rel?: string;
  variant?: 'primary' | 'secondary' | 'ghost';
}> = ({ children, className = '', onClick, href, target, rel, variant = 'primary' }) => {
  const ref = useRef<HTMLDivElement>(null);
  const x = useMotionValue(0);
  const y = useMotionValue(0);
  const sx = useSpring(x, { stiffness: 320, damping: 20 });
  const sy = useSpring(y, { stiffness: 320, damping: 20 });

  const handleMove = (e: React.MouseEvent) => {
    const rect = ref.current?.getBoundingClientRect();
    if (!rect) return;
    const dx = e.clientX - (rect.left + rect.width / 2);
    const dy = e.clientY - (rect.top + rect.height / 2);
    x.set(dx * 0.14);
    y.set(dy * 0.2);
  };

  const handleLeave = () => {
    x.set(0);
    y.set(0);
  };

  const variantClasses =
    variant === 'primary'
      ? 'bg-[var(--accent)] text-white shadow-[0_12px_32px_-8px_var(--accent-glow)] hover:brightness-110 border border-white/15'
      : variant === 'secondary'
      ? 'bg-[var(--surface)] text-[var(--text)] border border-[var(--hairline-strong)] hover:bg-[var(--surface-hover)]'
      : 'bg-transparent text-[var(--text-2)] border border-[var(--hairline)] hover:text-[var(--text)] hover:border-[var(--hairline-strong)]';

  const inner = (
    <motion.div
      ref={ref}
      style={{ x: sx, y: sy }}
      onMouseMove={handleMove}
      onMouseLeave={handleLeave}
      whileTap={{ scale: 0.96 }}
      className={`group relative inline-flex items-center justify-center gap-2.5 px-5 h-11 rounded-[14px] text-sm font-semibold tracking-tight cursor-pointer select-none overflow-hidden transition-colors ${variantClasses} ${className}`}
    >
      {children}
    </motion.div>
  );

  if (href) {
    return (
      <a href={href} target={target} rel={rel} onClick={onClick} className="inline-block">
        {inner}
      </a>
    );
  }
  return (
    <button type="button" onClick={onClick} className="inline-block bg-transparent border-0 p-0">
      {inner}
    </button>
  );
};

/**
 * Hover.dev 3D Perspective Tilt Card
 */
export const TiltCard: React.FC<{
  children: React.ReactNode;
  className?: string;
}> = ({ children, className = '' }) => {
  const rx = useMotionValue(0);
  const ry = useMotionValue(0);
  const srx = useSpring(rx, { stiffness: 250, damping: 24 });
  const sry = useSpring(ry, { stiffness: 250, damping: 24 });

  const onMove = (e: React.MouseEvent<HTMLDivElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const px = (e.clientX - rect.left) / rect.width - 0.5;
    const py = (e.clientY - rect.top) / rect.height - 0.5;
    rx.set(-py * 6);
    ry.set(px * 6);
  };

  const onLeave = () => {
    rx.set(0);
    ry.set(0);
  };

  return (
    <div style={{ perspective: 1100 }} className="h-full">
      <motion.div
        onMouseMove={onMove}
        onMouseLeave={onLeave}
        style={{ rotateX: srx, rotateY: sry, transformStyle: 'preserve-3d' }}
        className={`h-full will-change-transform ${className}`}
      >
        {children}
      </motion.div>
    </div>
  );
};

/**
 * Bencho.dev Tactile Spring Glow Switch
 */
export const BenchoSwitch: React.FC<{
  checked: boolean;
  onChange: (next: boolean) => void;
  label?: string;
  accentColor?: string;
}> = ({ checked, onChange, label, accentColor = 'var(--good)' }) => {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      onClick={() => onChange(!checked)}
      className="inline-flex items-center gap-2.5 cursor-pointer bg-transparent border-0 p-0 select-none group"
    >
      <div
        className="relative w-11 h-6 rounded-full p-0.5 transition-all duration-300 border"
        style={{
          backgroundColor: checked ? accentColor : 'var(--surface-soft)',
          borderColor: checked ? 'transparent' : 'var(--hairline-strong)',
          boxShadow: checked ? `0 0 18px -3px ${accentColor}` : 'none',
        }}
      >
        <motion.div
          layout
          transition={SPRING_SNAPPY}
          whileTap={{ scaleX: 1.25 }}
          className="w-4.5 h-4.5 rounded-full bg-white shadow-sm"
          style={{
            marginLeft: checked ? 'auto' : '0',
          }}
        />
      </div>
      {label && (
        <span className="text-xs font-medium text-[var(--text-2)] group-hover:text-[var(--text)] transition-colors">
          {label}
        </span>
      )}
    </button>
  );
};

/**
 * Bencho.dev Copy Button with morphing check micro-interaction
 */
export const BenchoCopyButton: React.FC<{
  text: string;
  label?: string;
  className?: string;
  onCopied?: () => void;
}> = ({ text, label = '复制', className = '', onCopied }) => {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      // Fallback ignored in insecure contexts
    }
    setCopied(true);
    onCopied?.();
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <motion.button
      type="button"
      whileTap={{ scale: 0.92 }}
      onClick={handleCopy}
      className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors cursor-pointer ${
        copied
          ? 'bg-[color-mix(in_srgb,var(--good)_16%,transparent)] text-[var(--good)] border-[color-mix(in_srgb,var(--good)_35%,transparent)]'
          : 'bg-[var(--surface-soft)] text-[var(--text-2)] border-[var(--hairline)] hover:text-[var(--text)] hover:border-[var(--hairline-strong)]'
      } ${className}`}
    >
      <motion.span
        key={copied ? 'check' : 'copy'}
        initial={{ scale: 0.5, opacity: 0, rotate: -25 }}
        animate={{ scale: 1, opacity: 1, rotate: 0 }}
        transition={SPRING_BOUNCY}
        className="inline-flex"
      >
        {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
      </motion.span>
      <span>{copied ? '已复制' : label}</span>
    </motion.button>
  );
};

/**
 * OriginKit Shimmer Eyebrow Pill
 */
export const ShimmerBadge: React.FC<{
  children: React.ReactNode;
  className?: string;
}> = ({ children, className = '' }) => (
  <div
    className={`relative inline-flex items-center gap-2.5 px-3.5 py-1.5 rounded-full kanso-glass overflow-hidden shimmer-sweep text-xs text-[var(--text-2)] ${className}`}
  >
    {children}
  </div>
);

/**
 * OriginKit Animated SVG Data Conduit Beam (visualizes real-time packet flow)
 */
export const AnimatedDataBeam: React.FC<{
  nodes: { label: string; sub: string; color: string }[];
}> = ({ nodes }) => {
  return (
    <div className="relative flex items-center justify-between gap-2 py-2">
      {/* Connecting SVG rail behind nodes */}
      <svg
        className="absolute inset-x-6 top-1/2 -translate-y-1/2 w-[calc(100%-3rem)] h-6 pointer-events-none"
        preserveAspectRatio="none"
        viewBox="0 0 400 24"
      >
        <line
          x1="0"
          y1="12"
          x2="400"
          y2="12"
          stroke="var(--hairline-strong)"
          strokeWidth="1.5"
          strokeDasharray="4 4"
        />
        <motion.line
          x1="0"
          y1="12"
          x2="400"
          y2="12"
          stroke="url(#kanso-beam-grad)"
          strokeWidth="2.5"
          strokeLinecap="round"
          initial={{ pathLength: 0.22, pathOffset: -0.25 }}
          animate={{ pathOffset: 1.05 }}
          transition={{ duration: 2.2, repeat: Infinity, ease: 'linear' }}
        />
        <defs>
          <linearGradient id="kanso-beam-grad" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stopColor="transparent" />
            <stop offset="50%" stopColor="var(--accent)" />
            <stop offset="100%" stopColor="var(--accent-2)" />
          </linearGradient>
        </defs>
      </svg>

      {nodes.map((n, idx) => (
        <motion.div
          key={n.label}
          initial={{ opacity: 0, y: 8 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ delay: idx * 0.08, duration: 0.35, ease: MOTION_EASE }}
          className="relative z-10 flex flex-col items-center px-2.5 py-2 rounded-xl bg-[var(--surface-solid)] border border-[var(--hairline-strong)] shadow-md min-w-[74px]"
        >
          <span
            className="w-2 h-2 rounded-full mb-1"
            style={{ backgroundColor: n.color, boxShadow: `0 0 10px ${n.color}` }}
          />
          <span className="mono text-[10.5px] font-semibold text-[var(--text)]">{n.label}</span>
          <span className="text-[9.5px] text-[var(--text-3)]">{n.sub}</span>
        </motion.div>
      ))}
    </div>
  );
};
