import React, { Component, type ReactNode } from 'react';
import { AnimatePresence, motion } from 'motion/react';
import {
  DotOrbit,
  GodRays,
  GrainGradient,
  MeshGradient,
  NeuroNoise,
  PulsingBorder,
  SmokeRing,
} from '@paper-design/shaders-react';
import type { PageId } from '../../data/kansoData';

interface ErrorBoundaryState {
  hasError: boolean;
}

class ShaderErrorBoundary extends Component<{ children: ReactNode; fallback: ReactNode }, ErrorBoundaryState> {
  state: ErrorBoundaryState = { hasError: false };
  static getDerivedStateFromError(): ErrorBoundaryState {
    return { hasError: true };
  }
  render() {
    if (this.state.hasError) return this.props.fallback;
    return this.props.children;
  }
}

export type ShaderStyle = 'mesh' | 'godrays' | 'grain' | 'neuro';

export const SHADER_OPTIONS: { id: ShaderStyle; label: string; tag: string }[] = [
  { id: 'mesh', label: 'Mesh 流光', tag: 'Fluid' },
  { id: 'godrays', label: 'GodRays 极光', tag: 'Rays' },
  { id: 'grain', label: 'Grain 胶片', tag: 'Editorial' },
  { id: 'neuro', label: 'Neuro 脉络', tag: 'Neural' },
];

interface ShaderBackdropProps {
  theme: 'dark' | 'light';
  activePage: PageId;
  shaderStyle: ShaderStyle;
}

const DARK_PALETTES: Record<PageId, string[]> = {
  overview: ['#07080c', '#181e46', '#0e2832', '#231642'],
  workbench: ['#07080c', '#0c2438', '#0f2d28', '#171c3a'],
  orb: ['#07080c', '#201447', '#0e2b42', '#2a1647'],
  architecture: ['#07080c', '#121f38', '#142a26', '#1e1b38'],
  download: ['#07080c', '#162344', '#0e2923', '#161b2f'],
};

const LIGHT_PALETTES: Record<PageId, string[]> = {
  overview: ['#f4f5f9', '#d8dfff', '#d2f5e9', '#e9e5ff'],
  workbench: ['#f4f5f9', '#d1ebff', '#d2f6eb', '#dfe4ff'],
  orb: ['#f4f5f9', '#e0d9ff', '#d4f0ff', '#efe1ff'],
  architecture: ['#f4f5f9', '#d9e4fa', '#d6f2e8', '#e5e8f6'],
  download: ['#f4f5f9', '#d8e3ff', '#d3f4e7', '#eaeef8'],
};

const RAY_COLORS_DARK: Record<PageId, string[]> = {
  overview: ['#7480ff', '#38bdf8', '#34d399'],
  workbench: ['#38bdf8', '#34d399', '#7480ff'],
  orb: ['#a855f7', '#7480ff', '#38bdf8'],
  architecture: ['#34d399', '#7480ff', '#38bdf8'],
  download: ['#7480ff', '#fbbf24', '#34d399'],
};

const RAY_COLORS_LIGHT: Record<PageId, string[]> = {
  overview: ['#6366f1', '#38bdf8', '#10b981'],
  workbench: ['#0ea5e9', '#10b981', '#6366f1'],
  orb: ['#8b5cf6', '#6366f1', '#0ea5e9'],
  architecture: ['#10b981', '#6366f1', '#0ea5e9'],
  download: ['#6366f1', '#f59e0b', '#10b981'],
};

export function canUseWebGL(): boolean {
  if (typeof window === 'undefined') return false;
  try {
    const canvas = document.createElement('canvas');
    return !!(canvas.getContext('webgl2') || canvas.getContext('webgl'));
  } catch {
    return false;
  }
}

export const ShaderBackdrop: React.FC<ShaderBackdropProps> = ({ theme, activePage, shaderStyle }) => {
  const reducedMotion =
    typeof window !== 'undefined' &&
    window.matchMedia &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  const webglOk = React.useMemo(() => canUseWebGL(), []);
  const colors = theme === 'dark' ? DARK_PALETTES[activePage] : LIGHT_PALETTES[activePage];
  const rayColors = theme === 'dark' ? RAY_COLORS_DARK[activePage] : RAY_COLORS_LIGHT[activePage];

  const fallbackAura = (
    <div
      className="fixed inset-0 pointer-events-none transition-all duration-700"
      style={{
        background:
          theme === 'dark'
            ? 'radial-gradient(840px 460px at 50% -8%, rgba(116,128,255,0.22), transparent 72%), radial-gradient(660px 420px at 84% 28%, rgba(52,211,153,0.12), transparent 72%)'
            : 'radial-gradient(840px 460px at 50% -8%, rgba(79,91,213,0.14), transparent 72%), radial-gradient(660px 420px at 84% 28%, rgba(5,150,105,0.09), transparent 72%)',
      }}
    />
  );

  return (
    <div className="fixed inset-0 z-0 pointer-events-none overflow-hidden" aria-hidden="true">
      {webglOk && !reducedMotion ? (
        <ShaderErrorBoundary fallback={fallbackAura}>
          <AnimatePresence mode="wait">
            <motion.div
              key={`${shaderStyle}-${theme}`}
              initial={{ opacity: 0 }}
              animate={{ opacity: theme === 'dark' ? 0.58 : 0.42 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.65, ease: [0.22, 1, 0.36, 1] }}
              className="absolute inset-0"
            >
              {shaderStyle === 'mesh' && (
                <MeshGradient
                  colors={colors}
                  distortion={0.76}
                  swirl={0.44}
                  grainMixer={0.14}
                  grainOverlay={0.07}
                  speed={0.22}
                  style={{ width: '100%', height: '100%' }}
                />
              )}
              {shaderStyle === 'godrays' && (
                <GodRays
                  colorBack={theme === 'dark' ? '#07080c' : '#f4f5f9'}
                  colorBloom={theme === 'dark' ? '#1c2452' : '#dbeafe'}
                  colors={rayColors}
                  bloom={0.42}
                  intensity={0.55}
                  density={0.48}
                  spotty={0.35}
                  midSize={0.28}
                  midIntensity={0.4}
                  offsetY={-0.38}
                  speed={0.24}
                  style={{ width: '100%', height: '100%' }}
                />
              )}
              {shaderStyle === 'grain' && (
                <GrainGradient
                  colorBack={theme === 'dark' ? '#07080c' : '#f4f5f9'}
                  colors={rayColors}
                  softness={0.72}
                  intensity={0.42}
                  noise={0.32}
                  shape="wave"
                  speed={0.25}
                  style={{ width: '100%', height: '100%' }}
                />
              )}
              {shaderStyle === 'neuro' && (
                <NeuroNoise
                  colorFront={theme === 'dark' ? '#7480ff' : '#4f5bd5'}
                  colorMid={theme === 'dark' ? '#1e3a5f' : '#93c5fd'}
                  colorBack={theme === 'dark' ? '#07080c' : '#f4f5f9'}
                  brightness={theme === 'dark' ? 0.44 : 0.68}
                  contrast={0.46}
                  speed={0.24}
                  scale={1.32}
                  style={{ width: '100%', height: '100%' }}
                />
              )}
            </motion.div>
          </AnimatePresence>
        </ShaderErrorBoundary>
      ) : (
        fallbackAura
      )}

      {/* Soft vignette to preserve crisp typography contrast */}
      <div
        className="absolute inset-0"
        style={{
          background:
            theme === 'dark'
              ? 'radial-gradient(ellipse 92% 72% at 50% 8%, transparent 14%, rgba(7, 8, 12, 0.87) 84%)'
              : 'radial-gradient(ellipse 92% 72% at 50% 8%, transparent 18%, rgba(244, 245, 249, 0.84) 86%)',
        }}
      />
      <div className="absolute inset-0 kanso-grid-overlay" />
    </div>
  );
};

/**
 * Dual-Layer Paper Shaders Orb Core (SmokeRing + DotOrbit) for OrbUI Agent Console
 */
export const ShaderOrbCore: React.FC<{
  theme: 'dark' | 'light';
  colors: string[];
  speed: number;
  className?: string;
}> = ({ theme, colors, speed, className = '' }) => {
  const webglOk = React.useMemo(() => canUseWebGL(), []);
  const bg = theme === 'dark' ? '#07080c' : '#f4f5f9';

  const fallback = (
    <div
      className="w-full h-full rounded-full animate-pulse"
      style={{
        background: `radial-gradient(circle at 35% 35%, ${colors[0]}, ${colors[1] ?? colors[0]} 55%, transparent 78%)`,
      }}
    />
  );

  if (!webglOk) return <div className={className}>{fallback}</div>;

  return (
    <div className={`relative w-full h-full ${className}`}>
      <ShaderErrorBoundary fallback={fallback}>
        <SmokeRing
          colorBack={bg}
          colors={colors}
          noiseScale={2.4}
          thickness={0.44}
          radius={0.34}
          innerShape={1.18}
          noiseIterations={5}
          speed={speed}
          style={{ width: '100%', height: '100%' }}
        />
        <div className="absolute inset-4 rounded-full overflow-hidden opacity-45 mix-blend-screen pointer-events-none">
          <DotOrbit
            colorBack="transparent"
            colors={colors}
            size={0.18}
            sizeRange={0.35}
            spreading={0.75}
            stepsPerColor={2}
            speed={speed * 1.15}
            style={{ width: '100%', height: '100%' }}
          />
        </div>
      </ShaderErrorBoundary>
    </div>
  );
};

/**
 * Paper Shaders PulsingBorder Wrapper for Flagship Studio Cards
 */
export const ShaderPulsingFrame: React.FC<{
  theme: 'dark' | 'light';
  colors?: string[];
  children: React.ReactNode;
  className?: string;
}> = ({
  theme,
  colors = ['#7480ff', '#38bdf8', '#34d399'],
  children,
  className = '',
}) => {
  const webglOk = React.useMemo(() => canUseWebGL(), []);
  const reducedMotion =
    typeof window !== 'undefined' &&
    window.matchMedia &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  return (
    <div className={`relative rounded-[24px] p-[1.5px] ${className}`}>
      {webglOk && !reducedMotion && (
        <ShaderErrorBoundary fallback={null}>
          <div className="absolute inset-0 rounded-[24px] overflow-hidden opacity-75 pointer-events-none" aria-hidden="true">
            <PulsingBorder
              colorBack={theme === 'dark' ? '#07080c' : '#f4f5f9'}
              colors={colors}
              roundness={0.22}
              thickness={0.05}
              softness={0.55}
              intensity={0.45}
              spots={4}
              spotSize={0.35}
              pulse={0.22}
              speed={0.55}
              style={{ width: '100%', height: '100%' }}
            />
          </div>
        </ShaderErrorBoundary>
      )}
      <div className="relative z-10 rounded-[22.5px] h-full">{children}</div>
    </div>
  );
};
