import { memo } from 'react'
import {
  LogOut,
  Moon,
  PanelLeft,
  Search,
  Sun,
} from 'lucide-react'
import { AnimatePresence, motion } from 'motion/react'

function TopBar({
  session,
  activeView,
  breadcrumb,
  theme,
  wsStatus,
  sidebarCollapsed,
  onToggleSidebar,
  onToggleTheme,
  onOpenPalette,
  onViewChange,
  onSignOut,
}) {
  const isLive = wsStatus === 'live'
  const isAnalyst = session?.role === 'analyst'

  return (
    <header
      className="h-12 w-full shrink-0 border-b px-3 sm:px-4 flex items-center justify-between gap-3"
      style={{
        backgroundColor: 'var(--hmg-surface)',
        borderColor: 'var(--hmg-border)',
      }}
    >
      {/* Left: Sidebar toggle + Breadcrumb */}
      <div className="flex items-center gap-2.5 min-w-0">
        <button
          type="button"
          onClick={onToggleSidebar}
          aria-label={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          className="h-8 w-8 rounded flex items-center justify-center border shrink-0 transition-colors"
          style={{
            borderColor: 'var(--hmg-border)',
            color: 'var(--hmg-text-secondary)',
            backgroundColor: 'var(--hmg-well)',
          }}
        >
          <PanelLeft className="w-3.5 h-3.5" strokeWidth={1.75} />
        </button>

        <div className="flex items-center gap-1.5 text-xs min-w-0 truncate">
          <span
            className="hidden sm:inline font-medium"
            style={{ color: 'var(--hmg-text-muted)' }}
          >
            {activeView === 'owner' ? 'Owner' : 'Analyst'}
          </span>
          <span
            className="hidden sm:inline"
            style={{ color: 'var(--hmg-border-strong)' }}
          >
            /
          </span>
          <span
            className="font-semibold truncate"
            style={{ color: 'var(--hmg-text-primary)' }}
          >
            {breadcrumb}
          </span>
        </div>
      </div>

      {/* Right: Ctrl+K, View Switcher (analyst), Theme, WS status, Sign Out */}
      <div className="flex items-center gap-2 shrink-0">
        <button
          type="button"
          onClick={onOpenPalette}
          aria-label="Open command palette"
          className="hidden md:inline-flex items-center gap-2 h-8 px-2.5 rounded border text-xs transition-colors"
          style={{
            backgroundColor: 'var(--hmg-well)',
            borderColor: 'var(--hmg-border)',
            color: 'var(--hmg-text-secondary)',
          }}
        >
          <Search className="w-3.5 h-3.5" strokeWidth={1.75} />
          <span>Commands</span>
          <kbd
            className="font-mono-tech text-[10px] px-1 py-0.2 rounded border"
            style={{
              borderColor: 'var(--hmg-border)',
              color: 'var(--hmg-text-muted)',
            }}
          >
            Ctrl+K
          </kbd>
        </button>

        {isAnalyst && (
          <div
            role="group"
            aria-label="Mode switcher"
            className="hidden sm:flex items-center p-0.5 rounded border"
            style={{
              backgroundColor: 'var(--hmg-well)',
              borderColor: 'var(--hmg-border)',
            }}
          >
            {[
              { id: 'owner', label: 'Owner' },
              { id: 'detective', label: 'Analyst' },
            ].map((opt) => {
              const active = activeView === opt.id
              return (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => onViewChange(opt.id)}
                  className="px-2.5 py-1 text-[11px] font-medium rounded transition-colors"
                  style={{
                    backgroundColor: active
                      ? 'var(--hmg-cta-bg)'
                      : 'transparent',
                    color: active
                      ? 'var(--hmg-cta-fg)'
                      : 'var(--hmg-text-secondary)',
                  }}
                >
                  {opt.label}
                </button>
              )
            })}
          </div>
        )}

        <span
          className="inline-flex items-center gap-1.5 h-8 px-2 rounded border font-mono-tech text-[11px]"
          style={{
            backgroundColor: 'var(--hmg-well)',
            borderColor: 'var(--hmg-border)',
            color: isLive ? 'var(--hmg-safe)' : 'var(--hmg-warn)',
          }}
          title={isLive ? 'Live stream connected' : 'Reconnecting stream'}
        >
          <span
            className="w-1.5 h-1.5 rounded-full"
            style={{
              backgroundColor: isLive ? 'var(--hmg-safe)' : 'var(--hmg-warn)',
            }}
          />
          <span className="hidden lg:inline">
            {isLive ? 'Live' : 'Reconnecting'}
          </span>
        </span>

        <button
          type="button"
          onClick={onToggleTheme}
          aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}
          className="h-8 w-8 rounded border flex items-center justify-center transition-colors overflow-hidden"
          style={{
            backgroundColor: 'var(--hmg-well)',
            borderColor: 'var(--hmg-border)',
            color: 'var(--hmg-text-secondary)',
          }}
        >
          <AnimatePresence mode="wait" initial={false}>
            {theme === 'dark' ? (
              <motion.span
                key="sun-icon"
                initial={{ opacity: 0, rotate: -35, scale: 0.85 }}
                animate={{ opacity: 1, rotate: 0, scale: 1 }}
                exit={{ opacity: 0, rotate: 35, scale: 0.85 }}
                transition={{ duration: 0.11, ease: 'easeOut' }}
                className="flex items-center justify-center"
              >
                <Sun className="w-3.5 h-3.5" strokeWidth={1.75} />
              </motion.span>
            ) : (
              <motion.span
                key="moon-icon"
                initial={{ opacity: 0, rotate: -35, scale: 0.85 }}
                animate={{ opacity: 1, rotate: 0, scale: 1 }}
                exit={{ opacity: 0, rotate: 35, scale: 0.85 }}
                transition={{ duration: 0.11, ease: 'easeOut' }}
                className="flex items-center justify-center"
              >
                <Moon className="w-3.5 h-3.5" strokeWidth={1.75} />
              </motion.span>
            )}
          </AnimatePresence>
        </button>

        <button
          type="button"
          onClick={onSignOut}
          aria-label="Sign out"
          className="h-8 px-2.5 rounded border inline-flex items-center gap-1.5 text-xs font-medium transition-colors"
          style={{
            backgroundColor: 'var(--hmg-well)',
            borderColor: 'var(--hmg-border)',
            color: 'var(--hmg-text-secondary)',
          }}
        >
          <LogOut className="w-3.5 h-3.5" strokeWidth={1.75} />
          <span className="hidden lg:inline">Sign Out</span>
        </button>
      </div>
    </header>
  )
}

export default memo(TopBar)
