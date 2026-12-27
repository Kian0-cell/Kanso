import React, { useEffect, useMemo, useRef, useState } from 'react';
import { AnimatePresence, motion } from 'motion/react';
import {
  Activity,
  ArrowRight,
  Command,
  Copy,
  Download,
  Layers,
  Moon,
  Search,
  Sparkles,
  Sun,
  Wand2,
  X,
} from 'lucide-react';
import { NAV_ITEMS, type PageId } from '../../data/kansoData';
import { SHADER_OPTIONS, type ShaderStyle } from './ShaderBackdrop';
import { MOTION_EASE, SPRING_SNAPPY } from './MotionPrimitives';

export interface ToastMessage {
  id: number;
  text: string;
  tone?: 'good' | 'accent';
}

export const ToastStack: React.FC<{ toasts: ToastMessage[] }> = ({ toasts }) => (
  <div className="fixed bottom-6 right-5 z-50 flex flex-col gap-2 pointer-events-none">
    <AnimatePresence>
      {toasts.map((t) => (
        <motion.div
          key={t.id}
          layout
          initial={{ opacity: 0, y: 16, scale: 0.94, filter: 'blur(4px)' }}
          animate={{ opacity: 1, y: 0, scale: 1, filter: 'blur(0px)' }}
          exit={{ opacity: 0, x: 24, scale: 0.94 }}
          transition={SPRING_SNAPPY}
          className="kanso-glass rounded-xl px-4 py-2.5 text-xs font-medium text-[var(--text)] border border-[var(--hairline-strong)] shadow-2xl flex items-center gap-2.5"
        >
          <span
            className="w-2 h-2 rounded-full shrink-0"
            style={{
              backgroundColor: t.tone === 'good' ? 'var(--good)' : 'var(--accent)',
              boxShadow: `0 0 10px ${t.tone === 'good' ? 'var(--good)' : 'var(--accent)'}`,
            }}
          />
          <span>{t.text}</span>
        </motion.div>
      ))}
    </AnimatePresence>
  </div>
);

interface CommandAction {
  id: string;
  group: string;
  label: string;
  hint: string;
  icon: React.ReactNode;
  run: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  activePage: PageId;
  onNavigate: (page: PageId) => void;
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
  shaderStyle: ShaderStyle;
  onShaderChange: (style: ShaderStyle) => void;
  onToast: (text: string, tone?: 'good' | 'accent') => void;
}

export const CommandPalette: React.FC<CommandPaletteProps> = ({
  open,
  onClose,
  activePage,
  onNavigate,
  theme,
  onToggleTheme,
  shaderStyle,
  onShaderChange,
  onToast,
}) => {
  const [query, setQuery] = useState('');
  const [cursor, setCursor] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  const actions = useMemo<CommandAction[]>(() => {
    const navIcons: Record<PageId, React.ReactNode> = {
      overview: <Command className="w-4 h-4 text-[var(--accent)]" />,
      workbench: <Activity className="w-4 h-4 text-[var(--good)]" />,
      orb: <Sparkles className="w-4 h-4 text-[var(--accent-4)]" />,
      architecture: <Layers className="w-4 h-4 text-[var(--accent-3)]" />,
      download: <Download className="w-4 h-4 text-[var(--warn)]" />,
    };

    return [
      ...NAV_ITEMS.map((item) => ({
        id: `nav-${item.id}`,
        group: '导航视图',
        label: `前往 ${item.label} (${item.en})`,
        hint: activePage === item.id ? '当前' : `键 ${item.shortcut}`,
        icon: navIcons[item.id],
        run: () => {
          onNavigate(item.id);
          onClose();
        },
      })),
      {
        id: 'toggle-theme',
        group: '外观与着色器',
        label: theme === 'dark' ? '切换至 Warm Daylight 浅色主题' : '切换至 Obsidian 深色主题',
        hint: 'Theme',
        icon: theme === 'dark' ? <Sun className="w-4 h-4 text-[var(--warn)]" /> : <Moon className="w-4 h-4 text-[var(--accent)]" />,
        run: () => {
          onToggleTheme();
          onToast(theme === 'dark' ? '已切换至浅色模式' : '已切换至深色模式', 'accent');
          onClose();
        },
      },
      ...SHADER_OPTIONS.map((sh) => ({
        id: `shader-${sh.id}`,
        group: '外观与着色器',
        label: `切换 WebGL 着色器 · ${sh.label}`,
        hint: shaderStyle === sh.id ? '运行中' : sh.tag,
        icon: <Wand2 className="w-4 h-4 text-[var(--accent)]" />,
        run: () => {
          onShaderChange(sh.id);
          onToast(`背景着色器已切换为 ${sh.label}`, 'accent');
          onClose();
        },
      })),
      {
        id: 'copy-test-cmd',
        group: '工程快捷命令',
        label: '复制全仓 Clippy & 单元测试命令',
        hint: 'cargo',
        icon: <Copy className="w-4 h-4 text-[var(--good)]" />,
        run: () => {
          navigator.clipboard?.writeText('cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace');
          onToast('已复制 Rust 工作区校验命令', 'good');
          onClose();
        },
      },
    ];
  }, [activePage, onClose, onNavigate, onShaderChange, onToast, onToggleTheme, shaderStyle, theme]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return actions;
    return actions.filter(
      (a) =>
        a.label.toLowerCase().includes(q) ||
        a.group.toLowerCase().includes(q) ||
        a.hint.toLowerCase().includes(q)
    );
  }, [actions, query]);

  useEffect(() => {
    setCursor(0);
  }, [query, open]);

  useEffect(() => {
    if (!open) {
      setQuery('');
      return;
    }
    const id = window.setTimeout(() => inputRef.current?.focus(), 40);
    return () => window.clearTimeout(id);
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      } else if (e.key === 'ArrowDown') {
        e.preventDefault();
        setCursor((c) => (filtered.length ? (c + 1) % filtered.length : 0));
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        setCursor((c) => (filtered.length ? (c - 1 + filtered.length) % filtered.length : 0));
      } else if (e.key === 'Enter' && filtered[cursor]) {
        e.preventDefault();
        filtered[cursor].run();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [cursor, filtered, onClose, open]);

  return (
    <AnimatePresence>
      {open && (
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: 0.18 }}
          onClick={onClose}
          className="fixed inset-0 z-50 bg-black/55 backdrop-blur-md flex items-start justify-center pt-[13vh] px-4"
        >
          <motion.div
            initial={{ opacity: 0, scale: 0.95, y: -12, filter: 'blur(6px)' }}
            animate={{ opacity: 1, scale: 1, y: 0, filter: 'blur(0px)' }}
            exit={{ opacity: 0, scale: 0.96, y: -8, filter: 'blur(4px)' }}
            transition={{ duration: 0.24, ease: MOTION_EASE }}
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-xl rounded-[22px] kanso-glass border border-[var(--hairline-strong)] overflow-hidden shadow-[0_32px_90px_-16px_rgba(0,0,0,0.75)]"
          >
            {/* Search Bar */}
            <div className="flex items-center gap-3 px-4 h-13 border-b border-[var(--hairline)]">
              <Search className="w-4 h-4 text-[var(--text-3)] shrink-0" />
              <input
                ref={inputRef}
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="输入视图名称、着色器或快捷操作…"
                className="flex-1 bg-transparent border-0 outline-none text-sm text-[var(--text)] placeholder:text-[var(--text-3)]"
              />
              <button
                type="button"
                onClick={onClose}
                className="p-1 rounded-lg text-[var(--text-3)] hover:text-[var(--text)] cursor-pointer bg-transparent border-0"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* Results */}
            <div className="max-h-[52vh] overflow-y-auto p-2 space-y-1">
              {filtered.length === 0 ? (
                <div className="py-10 text-center text-xs text-[var(--text-3)]">未找到匹配指令</div>
              ) : (
                filtered.map((item, idx) => {
                  const active = idx === cursor;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onMouseEnter={() => setCursor(idx)}
                      onClick={item.run}
                      className={`relative w-full flex items-center justify-between gap-3 px-3.5 py-2.5 rounded-xl text-left cursor-pointer border-0 transition-colors ${
                        active ? 'text-[var(--text)]' : 'text-[var(--text-2)] bg-transparent'
                      }`}
                    >
                      {active && (
                        <motion.span
                          layoutId="cmd-active-bg"
                          transition={SPRING_SNAPPY}
                          className="absolute inset-0 rounded-xl bg-[var(--accent-bg)] border border-[var(--accent)]/35"
                        />
                      )}
                      <div className="relative z-10 flex items-center gap-3 min-w-0">
                        {item.icon}
                        <div className="min-w-0">
                          <div className="text-xs font-semibold truncate">{item.label}</div>
                          <div className="text-[10.5px] text-[var(--text-3)]">{item.group}</div>
                        </div>
                      </div>
                      <div className="relative z-10 flex items-center gap-2 shrink-0">
                        <span className="mono text-[10.5px] px-2 py-0.5 rounded-md bg-[var(--surface-soft)] border border-[var(--hairline)] text-[var(--text-3)]">
                          {item.hint}
                        </span>
                        {active && <ArrowRight className="w-3.5 h-3.5 text-[var(--accent)]" />}
                      </div>
                    </button>
                  );
                })
              )}
            </div>

            {/* Footer hints */}
            <div className="px-4 py-2.5 border-t border-[var(--hairline)] bg-[var(--surface-soft)]/40 flex items-center justify-between text-[11px] text-[var(--text-3)] mono">
              <span>↑↓ 选择 · Enter 执行</span>
              <span>ESC 关闭 · ⌘K 随时呼出</span>
            </div>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
};
