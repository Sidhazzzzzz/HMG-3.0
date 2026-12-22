import { useEffect, useMemo, useRef, useState } from 'react'
import { Search } from 'lucide-react'
import { AnimatePresence, motion } from 'motion/react'

export default function CommandPalette({ open, onClose, commands = [] }) {
  const [query, setQuery] = useState('')
  const [activeIndex, setActiveIndex] = useState(0)
  const inputRef = useRef(null)

  const handleClose = () => {
    setQuery('')
    setActiveIndex(0)
    onClose()
  }

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return commands
    return commands.filter(
      (cmd) =>
        cmd.label.toLowerCase().includes(q) ||
        (cmd.group || '').toLowerCase().includes(q) ||
        (cmd.keywords || '').toLowerCase().includes(q),
    )
  }, [commands, query])

  useEffect(() => {
    if (!open) return undefined
    const timer = setTimeout(() => inputRef.current?.focus(), 20)
    return () => clearTimeout(timer)
  }, [open])

  useEffect(() => {
    if (!open) return undefined
    function onKeyDown(event) {
      if (event.key === 'Escape') {
        event.preventDefault()
        setQuery('')
        setActiveIndex(0)
        onClose()
      } else if (event.key === 'ArrowDown') {
        event.preventDefault()
        setActiveIndex((prev) =>
          filtered.length > 0 ? (prev + 1) % filtered.length : 0,
        )
      } else if (event.key === 'ArrowUp') {
        event.preventDefault()
        setActiveIndex((prev) =>
          filtered.length > 0
            ? (prev - 1 + filtered.length) % filtered.length
            : 0,
        )
      } else if (event.key === 'Enter' && filtered[activeIndex]) {
        event.preventDefault()
        const cmd = filtered[activeIndex]
        setQuery('')
        setActiveIndex(0)
        onClose()
        cmd.action()
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [open, filtered, activeIndex, onClose])

  return (
    <AnimatePresence>
      {open && (
        <motion.div
          key="cmd-backdrop"
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: 0.14, ease: 'easeOut' }}
          className="fixed inset-0 z-50 bg-black/50 flex items-start justify-center pt-[14vh] px-4"
          onClick={handleClose}
          role="dialog"
          aria-modal="true"
          aria-label="Command palette"
        >
          <motion.div
            key="cmd-dialog"
            initial={{ opacity: 0, y: -8, scale: 0.99 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: -8, scale: 0.99 }}
            transition={{ duration: 0.16, ease: 'easeOut' }}
            className="w-full max-w-lg rounded-md overflow-hidden border"
            style={{
              backgroundColor: 'var(--hmg-surface)',
              borderColor: 'var(--hmg-border-strong)',
              color: 'var(--hmg-text-primary)',
            }}
            onClick={(e) => e.stopPropagation()}
          >
            <div
              className="flex items-center gap-2.5 px-3.5 h-11 border-b"
              style={{ borderColor: 'var(--hmg-border)' }}
            >
              <Search
                className="w-4 h-4 shrink-0"
                style={{ color: 'var(--hmg-text-muted)' }}
                strokeWidth={1.75}
              />
              <input
                ref={inputRef}
                type="text"
                value={query}
                onChange={(e) => {
                  setQuery(e.target.value)
                  setActiveIndex(0)
                }}
                placeholder="Type a command..."
                aria-label="Filter commands"
                className="w-full bg-transparent text-sm focus:outline-none"
                style={{ color: 'var(--hmg-text-primary)' }}
              />
              <kbd
                className="font-mono-tech text-[10px] px-1.5 py-0.5 rounded border shrink-0"
                style={{
                  borderColor: 'var(--hmg-border)',
                  color: 'var(--hmg-text-muted)',
                }}
              >
                ESC
              </kbd>
            </div>

            <div className="max-h-72 overflow-y-auto py-1">
              {filtered.length === 0 ? (
                <div
                  className="px-4 py-6 text-xs text-center"
                  style={{ color: 'var(--hmg-text-muted)' }}
                >
                  No matching commands.
                </div>
              ) : (
                filtered.map((cmd, idx) => {
                  const selected = idx === activeIndex
                  return (
                    <button
                      key={cmd.id}
                      type="button"
                      onMouseEnter={() => setActiveIndex(idx)}
                      onClick={() => {
                        onClose()
                        cmd.action()
                      }}
                      className="w-full px-3.5 py-2 text-left flex items-center justify-between gap-3 text-xs transition-colors"
                      style={{
                        backgroundColor: selected
                          ? 'var(--hmg-hover)'
                          : 'transparent',
                        color: 'var(--hmg-text-primary)',
                      }}
                    >
                      <span className="flex items-center gap-2.5 min-w-0">
                        {cmd.icon && (
                          <cmd.icon
                            className="w-3.5 h-3.5 shrink-0"
                            style={{ color: 'var(--hmg-text-secondary)' }}
                            strokeWidth={1.75}
                          />
                        )}
                        <span className="truncate font-medium">{cmd.label}</span>
                      </span>
                      {cmd.group && (
                        <span
                          className="font-mono-tech text-[10px] shrink-0"
                          style={{ color: 'var(--hmg-text-muted)' }}
                        >
                          {cmd.group}
                        </span>
                      )}
                    </button>
                  )
                })
              )}
            </div>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  )
}
