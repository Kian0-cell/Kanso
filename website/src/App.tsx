import React, { useCallback, useEffect, useState } from 'react';
import { AnimatePresence, MotionConfig, motion, useScroll, useSpring } from 'motion/react';
import { Command, ExternalLink, Moon, Sun } from 'lucide-react';
import { NAV_ITEMS, type PageId } from './data/kansoData';
import { useGitHubRelease } from './hooks/useGitHubRelease';
import { ShaderBackdrop, type ShaderStyle } from './components/primitives/ShaderBackdrop';
import {
  MOTION_EASE,
  RouteTransitionHud,
  SPRING_SNAPPY,
  ViewTransitionStage,
} from './components/primitives/MotionPrimitives';
import {
  CommandPalette,
  ToastStack,
  type ToastMessage,
} from './components/primitives/CommandPalette';
import { OverviewView } from './components/OverviewView';
import { WorkbenchView } from './components/WorkbenchView';
import { OrbDiagnosticsView } from './components/OrbDiagnosticsView';
import { ArchitectureView } from './components/ArchitectureView';
import { DownloadView } from './components/DownloadView';

const PAGE_INDEX: Record<PageId, number> = {
  overview: 0,
  workbench: 1,
  orb: 2,
  architecture: 3,
  download: 4,
};

function readInitialPage(): PageId {
  if (typeof window === 'undefined') return 'overview';
  const hash = window.location.hash.replace('#', '') as PageId;
  return hash in PAGE_INDEX ? hash : 'overview';
}

function readInitialTheme(): 'dark' | 'light' {
  if (typeof document === 'undefined') return 'dark';
  const attr = document.documentElement.getAttribute('data-theme');
  return attr === 'light' ? 'light' : 'dark';
}

export const App: React.FC = () => {
  const [activePage, setActivePage] = useState<PageId>(readInitialPage);
  const [direction, setDirection] = useState<number>(1);
  const [transitionTick, setTransitionTick] = useState<number>(0);
  const [theme, setTheme] = useState<'dark' | 'light'>(readInitialTheme);
  const [shaderStyle, setShaderStyle] = useState<ShaderStyle>('mesh');
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [toasts, setToasts] = useState<ToastMessage[]>([]);
  const release = useGitHubRelease();

  const { scrollYProgress } = useScroll();
  const smoothProgress = useSpring(scrollYProgress, {
    stiffness: 220,
    damping: 32,
    restDelta: 0.001,
  });

  const pushToast = useCallback((text: string, tone: 'good' | 'accent' = 'accent') => {
    const id = Date.now() + Math.floor(Math.random() * 1000);
    setToasts((prev) => [...prev.slice(-2), { id, text, tone }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 2400);
  }, []);

  const navigate = useCallback(
    (nextPage: PageId) => {
      if (nextPage === activePage) return;
      const dir = PAGE_INDEX[nextPage] >= PAGE_INDEX[activePage] ? 1 : -1;
      setDirection(dir);
      setActivePage(nextPage);
      setTransitionTick((t) => t + 1);
      if (window.location.hash !== `#${nextPage}`) {
        window.history.pushState(null, '', `#${nextPage}`);
      }
      window.scrollTo({ top: 0, behavior: 'smooth' });
    },
    [activePage]
  );

  // Sync browser Back/Forward hash navigation
  useEffect(() => {
    const onHashChange = () => {
      const target = readInitialPage();
      setActivePage((prev) => {
        if (prev === target) return prev;
        setDirection(PAGE_INDEX[target] >= PAGE_INDEX[prev] ? 1 : -1);
        setTransitionTick((t) => t + 1);
        return target;
      });
    };
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  // Keyboard 1-5 view switcher + Cmd/Ctrl+K command palette
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((v) => !v);
        return;
      }
      if (paletteOpen || e.metaKey || e.ctrlKey || e.altKey) return;
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (tag === 'INPUT' || tag === 'TEXTAREA') return;
      const item = NAV_ITEMS.find((n) => n.shortcut === e.key);
      if (item) navigate(item.id);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [navigate, paletteOpen]);

  const toggleTheme = useCallback(() => {
    setTheme((prev) => {
      const next = prev === 'dark' ? 'light' : 'dark';
      document.documentElement.setAttribute('data-theme', next);
      try {
        localStorage.setItem('kanso-theme', next);
      } catch {
        // Ignore storage failures
      }
      return next;
    });
  }, []);

  const currentNav = NAV_ITEMS.find((n) => n.id === activePage) ?? NAV_ITEMS[0];

  return (
    <MotionConfig reducedMotion="user">
      <div className="min-h-screen relative flex flex-col text-[var(--text)] selection:bg-[var(--accent)]/30">
        {/* Adaptive 4-Engine Paper Shaders WebGL Background */}
        <ShaderBackdrop theme={theme} activePage={activePage} shaderStyle={shaderStyle} />

        {/* Live Scroll Progress Hairline */}
        <motion.div
          style={{ scaleX: smoothProgress }}
          className="fixed top-0 left-0 right-0 h-[2px] origin-left z-50 pointer-events-none opacity-85"
          aria-hidden="true"
        >
          <div
            className="w-full h-full"
            style={{
              background: 'linear-gradient(90deg, var(--accent), var(--accent-2), var(--accent-3))',
            }}
          />
        </motion.div>

        {/* View-Switch Luminous Sweep Pulse */}
        <AnimatePresence>
          {transitionTick > 0 && (
            <motion.div
              key={transitionTick}
              initial={{ scaleX: 0, opacity: 1 }}
              animate={{ scaleX: 1, opacity: 0 }}
              transition={{ duration: 0.65, ease: MOTION_EASE }}
              className="fixed top-0 left-0 right-0 h-[2.5px] origin-left z-50 pointer-events-none"
              style={{
                background: 'linear-gradient(90deg, var(--accent), var(--accent-2), var(--accent-3))',
              }}
            />
          )}
        </AnimatePresence>

        {/* Transitions.dev Floating Route Transition HUD */}
        <RouteTransitionHud
          tick={transitionTick}
          label={currentNav.label}
          en={currentNav.en}
          shortcut={currentNav.shortcut}
        />

        {/* Floating Glass Topbar */}
        <header className="sticky top-0 z-40 px-4 sm:px-6 pt-3.5 pb-2">
          <div className="max-w-6xl mx-auto kanso-glass rounded-2xl px-4 sm:px-5 h-15 flex items-center justify-between gap-3">
            {/* Brand */}
            <button
              type="button"
              onClick={() => navigate('overview')}
              className="inline-flex items-center gap-2.5 bg-transparent border-0 p-0 cursor-pointer text-left shrink-0"
            >
              <img
                src="./assets/kanso_logo_dark.png"
                alt="Kanso"
                className="w-7 h-7 object-contain drop-shadow-[0_2px_8px_rgba(116,128,255,0.3)]"
              />
              <span className="font-bold text-[15px] tracking-tight text-[var(--text)]">Kanso</span>
              <span className="text-[var(--text-3)] hidden sm:inline">/</span>
              <span className="text-xs text-[var(--text-2)] hidden sm:inline">简素</span>
            </button>

            {/* Desktop Shared-Element Navigation Capsule (transitions.dev layoutId) */}
            <nav className="hidden md:flex items-center gap-1 p-1 rounded-xl bg-[var(--surface-soft)] border border-[var(--hairline)]">
              {NAV_ITEMS.map((item) => {
                const active = activePage === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => navigate(item.id)}
                    className={`relative px-3.5 py-1.5 rounded-lg text-xs font-semibold cursor-pointer border-0 bg-transparent transition-colors ${
                      active ? 'text-white' : 'text-[var(--text-2)] hover:text-[var(--text)]'
                    }`}
                  >
                    {active && (
                      <motion.span
                        layoutId="topbar-nav-pill"
                        transition={SPRING_SNAPPY}
                        className="absolute inset-0 rounded-lg bg-[var(--accent)] shadow-sm"
                      />
                    )}
                    <span className="relative z-10 inline-flex items-center gap-1.5">
                      <span>{item.label}</span>
                    </span>
                  </button>
                );
              })}
            </nav>

            {/* Right Controls */}
            <div className="flex items-center gap-2 shrink-0">
              {/* Bencho.dev Quick Command Palette Trigger */}
              <motion.button
                type="button"
                whileTap={{ scale: 0.94 }}
                onClick={() => setPaletteOpen(true)}
                className="inline-flex items-center gap-1.5 px-2.5 h-8 rounded-xl bg-[var(--surface-soft)] border border-[var(--hairline)] hover:border-[var(--hairline-strong)] text-xs text-[var(--text-2)] hover:text-[var(--text)] cursor-pointer transition-colors"
                title="打开快捷指令面板 (Ctrl+K / ⌘K)"
              >
                <Command className="w-3.5 h-3.5 text-[var(--accent)]" />
                <span className="hidden sm:inline text-[11.5px]">指令</span>
                <kbd className="mono text-[10px] px-1.5 py-0.2 rounded bg-[var(--canvas)]/60 border border-[var(--hairline)] text-[var(--text-3)]">
                  ⌘K
                </kbd>
              </motion.button>

              <a
                href="https://github.com/Kian0-cell/Kanso"
                target="_blank"
                rel="noreferrer"
                className="hidden sm:inline-flex items-center gap-1.5 px-3 h-8 rounded-xl bg-[var(--surface-soft)] border border-[var(--hairline)] hover:border-[var(--hairline-strong)] text-xs font-medium text-[var(--text-2)] hover:text-[var(--text)] transition-colors"
              >
                <span>GitHub</span>
                <ExternalLink className="w-3 h-3 opacity-70" />
              </a>

              {/* Theme Toggle with Spring Icon Rotation */}
              <motion.button
                type="button"
                whileTap={{ scale: 0.9 }}
                onClick={toggleTheme}
                aria-label="切换深浅色主题"
                title={theme === 'dark' ? '切换至 Warm Daylight 浅色' : '切换至 Obsidian 深色'}
                className="w-8.5 h-8.5 rounded-xl bg-[var(--surface-soft)] border border-[var(--hairline)] hover:border-[var(--hairline-strong)] flex items-center justify-center text-[var(--text)] cursor-pointer transition-colors"
              >
                <AnimatePresence mode="wait" initial={false}>
                  <motion.span
                    key={theme}
                    initial={{ rotate: -60, opacity: 0, scale: 0.7 }}
                    animate={{ rotate: 0, opacity: 1, scale: 1 }}
                    exit={{ rotate: 60, opacity: 0, scale: 0.7 }}
                    transition={SPRING_SNAPPY}
                    className="inline-flex"
                  >
                    {theme === 'dark' ? (
                      <Sun className="w-4 h-4 text-[var(--warn)]" />
                    ) : (
                      <Moon className="w-4 h-4 text-[var(--accent)]" />
                    )}
                  </motion.span>
                </AnimatePresence>
              </motion.button>
            </div>
          </div>

          {/* Mobile Scrollable Nav Capsule */}
          <nav className="md:hidden max-w-6xl mx-auto mt-2 flex items-center gap-1 overflow-x-auto p-1 rounded-xl kanso-glass">
            {NAV_ITEMS.map((item) => {
              const active = activePage === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => navigate(item.id)}
                  className={`relative px-3 py-1.5 rounded-lg text-xs font-semibold whitespace-nowrap cursor-pointer border-0 bg-transparent transition-colors ${
                    active ? 'text-white' : 'text-[var(--text-2)]'
                  }`}
                >
                  {active && (
                    <motion.span
                      layoutId="mobile-nav-pill"
                      transition={SPRING_SNAPPY}
                      className="absolute inset-0 rounded-lg bg-[var(--accent)]"
                    />
                  )}
                  <span className="relative z-10">{item.label}</span>
                </button>
              );
            })}
          </nav>
        </header>

        {/* Per-View Signature Animated Page Stage */}
        <main className="relative z-10 flex-1 w-full max-w-6xl mx-auto px-4 sm:px-6 pt-6 sm:pt-10">
          <AnimatePresence mode="wait" initial={false}>
            {activePage === 'overview' && (
              <ViewTransitionStage key="overview" viewKey="overview" direction={direction}>
                <OverviewView
                  release={release}
                  theme={theme}
                  onNavigate={navigate}
                  shaderStyle={shaderStyle}
                  onShaderStyleChange={(s) => {
                    setShaderStyle(s);
                    pushToast(`已切换背景着色器 · ${s.toUpperCase()}`, 'accent');
                  }}
                />
              </ViewTransitionStage>
            )}
            {activePage === 'workbench' && (
              <ViewTransitionStage key="workbench" viewKey="workbench" direction={direction}>
                <WorkbenchView />
              </ViewTransitionStage>
            )}
            {activePage === 'orb' && (
              <ViewTransitionStage key="orb" viewKey="orb" direction={direction}>
                <OrbDiagnosticsView theme={theme} onToast={pushToast} />
              </ViewTransitionStage>
            )}
            {activePage === 'architecture' && (
              <ViewTransitionStage key="architecture" viewKey="architecture" direction={direction}>
                <ArchitectureView />
              </ViewTransitionStage>
            )}
            {activePage === 'download' && (
              <ViewTransitionStage key="download" viewKey="download" direction={direction}>
                <DownloadView release={release} theme={theme} onToast={pushToast} />
              </ViewTransitionStage>
            )}
          </AnimatePresence>
        </main>

        {/* Refined Minimal Footer */}
        <footer className="relative z-10 mt-auto border-t border-[var(--hairline)] bg-[var(--canvas)]/60 backdrop-blur-md">
          <div className="max-w-6xl mx-auto px-4 sm:px-6 py-7 flex flex-col sm:flex-row items-center justify-between gap-4 text-xs text-[var(--text-3)]">
            <div className="flex items-center gap-2">
              <span className="font-semibold text-[var(--text)]">Kanso</span>
              <span>· powered by Xo pure-Rust kernel</span>
              <span className="hidden md:inline text-[var(--hairline-strong)]">|</span>
              <span className="hidden md:inline mono text-[11px]">按 1–5 切换视图 · ⌘K 打开指令面板</span>
            </div>
            <div className="flex items-center gap-5">
              <a
                href="https://github.com/Kian0-cell/Kanso"
                target="_blank"
                rel="noreferrer"
                className="hover:text-[var(--text)] transition-colors"
              >
                GitHub
              </a>
              <a
                href="https://github.com/Kian0-cell/Kanso/releases"
                target="_blank"
                rel="noreferrer"
                className="hover:text-[var(--text)] transition-colors"
              >
                Releases ({release.version})
              </a>
              <a
                href="https://github.com/Kian0-cell/Kanso/blob/main/LICENSE"
                target="_blank"
                rel="noreferrer"
                className="hover:text-[var(--text)] transition-colors"
              >
                AGPL-3.0-only
              </a>
            </div>
          </div>
        </footer>

        {/* Command Palette & Floating Micro-Toasts */}
        <CommandPalette
          open={paletteOpen}
          onClose={() => setPaletteOpen(false)}
          activePage={activePage}
          onNavigate={navigate}
          theme={theme}
          onToggleTheme={toggleTheme}
          shaderStyle={shaderStyle}
          onShaderChange={setShaderStyle}
          onToast={pushToast}
        />
        <ToastStack toasts={toasts} />
      </div>
    </MotionConfig>
  );
};

export default App;
