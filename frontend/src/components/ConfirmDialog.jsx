import { useEffect, useRef, useState } from 'react'
import { Eye, EyeOff, Loader2, X } from 'lucide-react'
import { AnimatePresence, motion } from 'motion/react'

export default function ConfirmDialog({
  open,
  title,
  description,
  note = null,
  confirmLabel = 'Confirm',
  cancelLabel = 'Cancel',
  requirePin = false,
  busy = false,
  error = null,
  onClearError,
  onCancel,
  onConfirm,
}) {
  const [pin, setPin] = useState('')
  const [showPin, setShowPin] = useState(false)
  const pinInputRef = useRef(null)

  useEffect(() => {
    if (!open || !requirePin) return undefined
    const timer = setTimeout(() => pinInputRef.current?.focus(), 40)
    return () => clearTimeout(timer)
  }, [open, requirePin])

  useEffect(() => {
    if (!open) return undefined
    function onKeyDown(event) {
      if (event.key === 'Escape' && !busy) {
        event.preventDefault()
        setPin('')
        setShowPin(false)
        onCancel()
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [open, busy, onCancel])

  function handleCancel() {
    if (busy) return
    setPin('')
    setShowPin(false)
    onCancel()
  }

  function handleSubmit(event) {
    event.preventDefault()
    if (busy) return
    const trimmed = pin.trim()
    setShowPin(false)
    onConfirm(requirePin ? trimmed : null)
  }

  return (
    <AnimatePresence>
      {open && (
        <motion.div
          key="confirm-backdrop"
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: 0.14 }}
          className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center px-4"
          onClick={handleCancel}
          role="dialog"
          aria-modal="true"
          aria-label={title}
        >
          <motion.form
            key="confirm-panel"
            initial={{ opacity: 0, y: -6, scale: 0.99 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: -6, scale: 0.99 }}
            transition={{ duration: 0.16, ease: 'easeOut' }}
            onSubmit={handleSubmit}
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-md rounded-md border overflow-hidden"
            style={{
              backgroundColor: 'var(--hmg-surface)',
              borderColor: 'var(--hmg-border-strong)',
              color: 'var(--hmg-text-primary)',
            }}
          >
            <div
              className="px-5 h-12 border-b flex items-center justify-between gap-2"
              style={{ borderColor: 'var(--hmg-border)' }}
            >
              <h2 className="text-sm font-semibold tracking-tight">{title}</h2>
              <button
                type="button"
                aria-label="Close dialog"
                onClick={handleCancel}
                disabled={busy}
                className="h-7 w-7 rounded border flex items-center justify-center"
                style={{
                  borderColor: 'var(--hmg-border)',
                  color: 'var(--hmg-text-secondary)',
                }}
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>

            <div className="p-5 space-y-3.5 text-xs leading-relaxed">
              <p style={{ color: 'var(--hmg-text-secondary)' }}>{description}</p>

              {note && (
                <div
                  className="p-3 rounded border"
                  style={{
                    backgroundColor: 'var(--hmg-well)',
                    borderColor: 'var(--hmg-border)',
                    color: 'var(--hmg-text-secondary)',
                  }}
                >
                  {note}
                </div>
              )}

              {requirePin && (
                <div className="space-y-1.5">
                  <label
                    htmlFor="confirm-owner-pin"
                    className="block font-medium"
                    style={{ color: 'var(--hmg-text-secondary)' }}
                  >
                    Re-enter Staff PIN to confirm
                  </label>
                  <div className="relative">
                    <input
                      ref={pinInputRef}
                      id="confirm-owner-pin"
                      type={showPin ? 'text' : 'password'}
                      inputMode="numeric"
                      autoComplete="current-password"
                      spellCheck={false}
                      value={pin}
                      onChange={(e) => {
                        setPin(e.target.value)
                        if (error && onClearError) onClearError()
                      }}
                      placeholder="Enter staff PIN"
                      required
                      className="w-full h-10 font-mono-tech text-sm tracking-widest rounded border pl-3 pr-11"
                      style={{
                        backgroundColor: 'var(--hmg-well)',
                        borderColor: 'var(--hmg-border)',
                        color: 'var(--hmg-text-primary)',
                      }}
                    />
                    <button
                      type="button"
                      tabIndex={-1}
                      aria-label={showPin ? 'Hide PIN' : 'Show PIN'}
                      onClick={() => setShowPin((p) => !p)}
                      className="h-10 w-10 flex items-center justify-center absolute right-0 top-0"
                      style={{ color: 'var(--hmg-text-secondary)' }}
                    >
                      {showPin ? (
                        <EyeOff className="w-4 h-4" />
                      ) : (
                        <Eye className="w-4 h-4" />
                      )}
                    </button>
                  </div>
                </div>
              )}

              {error && (
                <div
                  role="alert"
                  className="px-3 py-2 rounded border"
                  style={{
                    borderColor: 'var(--hmg-danger)',
                    color: 'var(--hmg-danger)',
                    backgroundColor: 'var(--hmg-well)',
                  }}
                >
                  {error}
                </div>
              )}
            </div>

            <div
              className="px-5 py-3 border-t flex items-center justify-end gap-2"
              style={{
                borderColor: 'var(--hmg-border)',
                backgroundColor: 'var(--hmg-well)',
              }}
            >
              <button
                type="button"
                onClick={handleCancel}
                disabled={busy}
                className="px-3 py-1.5 rounded border text-xs font-medium disabled:opacity-50"
                style={{
                  borderColor: 'var(--hmg-border-strong)',
                  backgroundColor: 'var(--hmg-surface)',
                  color: 'var(--hmg-text-primary)',
                }}
              >
                {cancelLabel}
              </button>
              <motion.button
                type="submit"
                whileTap={{ scale: 0.985 }}
                disabled={busy || (requirePin && !pin.trim())}
                className="px-3 py-1.5 rounded text-xs font-medium inline-flex items-center gap-1.5 disabled:opacity-50"
                style={{
                  backgroundColor: 'var(--hmg-cta-bg)',
                  color: 'var(--hmg-cta-fg)',
                }}
              >
                {busy && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                <span>{confirmLabel}</span>
              </motion.button>
            </div>
          </motion.form>
        </motion.div>
      )}
    </AnimatePresence>
  )
}
