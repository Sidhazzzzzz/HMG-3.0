import { useEffect, useRef, useState } from 'react'
import { Eye, EyeOff, Loader2, ShieldCheck } from 'lucide-react'
import { AnimatePresence, motion } from 'motion/react'
import { loginWithCredentials, loginWithPin } from '../api'

const TAB_SPRING = { type: 'spring', stiffness: 450, damping: 34 }

export default function LoginScreen({ onAuthenticated }) {
  const [tab, setTab] = useState('owner')
  const [pin, setPin] = useState('')
  const [showPin, setShowPin] = useState(false)
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState(null)
  const [shakeCount, setShakeCount] = useState(0)

  const pinInputRef = useRef(null)
  const usernameInputRef = useRef(null)

  useEffect(() => {
    const target = tab === 'owner' ? pinInputRef.current : usernameInputRef.current
    if (target) target.focus()
  }, [tab])

  function handleTabSwitch(nextTab) {
    if (nextTab === tab) return
    setTab(nextTab)
    setShowPin(false)
    setShowPassword(false)
    setError(null)
  }

  function handleFieldChange(setter) {
    return (event) => {
      setter(event.target.value)
      if (error) setError(null)
    }
  }

  async function handleSubmit(event) {
    event.preventDefault()
    if (submitting) return
    setShowPin(false)
    setShowPassword(false)
    setError(null)
    setSubmitting(true)

    try {
      const data =
        tab === 'owner'
          ? await loginWithPin(pin.trim())
          : await loginWithCredentials(username.trim(), password)
      onAuthenticated({
        token: data.access_token,
        actor: data.actor,
        role: data.role,
      })
    } catch (err) {
      setError(err.message || 'Sign in failed')
      setShakeCount((n) => n + 1)
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div
      className="min-h-screen flex items-center justify-center px-4 py-10 font-sans-ui"
      style={{
        backgroundColor: 'var(--hmg-canvas)',
        color: 'var(--hmg-text-primary)',
      }}
    >
      <motion.div
        key={shakeCount}
        initial={shakeCount > 0 ? { x: 0 } : { opacity: 0, y: 8 }}
        animate={
          shakeCount > 0 ? { x: [0, -6, 6, -4, 4, 0] } : { opacity: 1, y: 0 }
        }
        transition={
          shakeCount > 0
            ? { duration: 0.24, ease: 'easeOut' }
            : { duration: 0.18, ease: 'easeOut' }
        }
        className="w-full max-w-sm rounded-md overflow-hidden border"
        style={{
          backgroundColor: 'var(--hmg-surface)',
          borderColor: 'var(--hmg-border)',
        }}
      >
        {/* Header */}
        <div
          className="px-6 pt-5 pb-4 border-b flex items-center justify-between"
          style={{ borderColor: 'var(--hmg-border)' }}
        >
          <div className="flex items-center gap-2">
            <span className="text-sm font-semibold tracking-tight">HMG</span>
            <span
              className="font-mono-tech text-[10px] px-1.5 py-0.5 rounded border leading-none"
              style={{
                backgroundColor: 'var(--hmg-well)',
                borderColor: 'var(--hmg-border)',
                color: 'var(--hmg-text-secondary)',
              }}
            >
              v3.0
            </span>
          </div>
          <span
            className="inline-flex items-center gap-1.5 font-mono-tech text-[11px]"
            style={{ color: 'var(--hmg-safe)' }}
          >
            <ShieldCheck className="w-3.5 h-3.5" strokeWidth={1.75} />
            Local Gateway
          </span>
        </div>

        {/* Role Tabs */}
        <div
          role="tablist"
          aria-label="Sign in role"
          className="p-1.5 border-b grid grid-cols-2 gap-1"
          style={{
            backgroundColor: 'var(--hmg-well)',
            borderColor: 'var(--hmg-border)',
          }}
        >
          {[
            { id: 'owner', label: 'Clinic Owner' },
            { id: 'analyst', label: 'SOC Analyst' },
          ].map((item) => {
            const active = tab === item.id
            return (
              <button
                key={item.id}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => handleTabSwitch(item.id)}
                className="relative px-3 py-1.5 text-xs font-medium rounded transition-colors"
                style={{
                  color: active
                    ? 'var(--hmg-text-primary)'
                    : 'var(--hmg-text-secondary)',
                }}
              >
                {active && (
                  <motion.span
                    layoutId="login-role-tab"
                    transition={TAB_SPRING}
                    className="absolute inset-0 rounded border"
                    style={{
                      backgroundColor: 'var(--hmg-surface)',
                      borderColor: 'var(--hmg-border-strong)',
                    }}
                  />
                )}
                <span className="relative z-10">{item.label}</span>
              </button>
            )
          })}
        </div>

        {/* Form */}
        <form onSubmit={handleSubmit} className="p-6 space-y-4">
          <AnimatePresence mode="wait" initial={false}>
            {tab === 'owner' ? (
              <motion.div
                key="owner-form"
                initial={{ opacity: 0, y: 4 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -4 }}
                transition={{ duration: 0.16, ease: 'easeOut' }}
                className="space-y-1.5"
              >
                <label
                  htmlFor="owner-pin"
                  className="block text-xs font-medium"
                  style={{ color: 'var(--hmg-text-secondary)' }}
                >
                  Staff PIN
                </label>
                <div className="relative">
                  <input
                    ref={pinInputRef}
                    id="owner-pin"
                    type={showPin ? 'text' : 'password'}
                    inputMode="numeric"
                    autoComplete="current-password"
                    spellCheck={false}
                    placeholder="Enter staff PIN"
                    value={pin}
                    onChange={handleFieldChange(setPin)}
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
                    onClick={() => setShowPin((prev) => !prev)}
                    className="h-10 w-10 flex items-center justify-center absolute right-0 top-0"
                    style={{ color: 'var(--hmg-text-secondary)' }}
                  >
                    {showPin ? (
                      <EyeOff className="w-4 h-4" strokeWidth={1.75} />
                    ) : (
                      <Eye className="w-4 h-4" strokeWidth={1.75} />
                    )}
                  </button>
                </div>
              </motion.div>
            ) : (
              <motion.div
                key="analyst-form"
                initial={{ opacity: 0, y: 4 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -4 }}
                transition={{ duration: 0.16, ease: 'easeOut' }}
                className="space-y-3"
              >
                <div className="space-y-1.5">
                  <label
                    htmlFor="analyst-user"
                    className="block text-xs font-medium"
                    style={{ color: 'var(--hmg-text-secondary)' }}
                  >
                    Username
                  </label>
                  <input
                    ref={usernameInputRef}
                    id="analyst-user"
                    type="text"
                    autoComplete="username"
                    spellCheck={false}
                    placeholder="Enter username"
                    value={username}
                    onChange={handleFieldChange(setUsername)}
                    required
                    className="w-full h-10 font-mono-tech text-sm rounded border px-3"
                    style={{
                      backgroundColor: 'var(--hmg-well)',
                      borderColor: 'var(--hmg-border)',
                      color: 'var(--hmg-text-primary)',
                    }}
                  />
                </div>

                <div className="space-y-1.5">
                  <label
                    htmlFor="analyst-pass"
                    className="block text-xs font-medium"
                    style={{ color: 'var(--hmg-text-secondary)' }}
                  >
                    Password
                  </label>
                  <div className="relative">
                    <input
                      id="analyst-pass"
                      type={showPassword ? 'text' : 'password'}
                      autoComplete="current-password"
                      spellCheck={false}
                      placeholder="Enter password"
                      value={password}
                      onChange={handleFieldChange(setPassword)}
                      required
                      className="w-full h-10 font-mono-tech text-sm rounded border pl-3 pr-11"
                      style={{
                        backgroundColor: 'var(--hmg-well)',
                        borderColor: 'var(--hmg-border)',
                        color: 'var(--hmg-text-primary)',
                      }}
                    />
                    <button
                      type="button"
                      tabIndex={-1}
                      aria-label={showPassword ? 'Hide password' : 'Show password'}
                      onClick={() => setShowPassword((prev) => !prev)}
                      className="h-10 w-10 flex items-center justify-center absolute right-0 top-0"
                      style={{ color: 'var(--hmg-text-secondary)' }}
                    >
                      {showPassword ? (
                        <EyeOff className="w-4 h-4" strokeWidth={1.75} />
                      ) : (
                        <Eye className="w-4 h-4" strokeWidth={1.75} />
                      )}
                    </button>
                  </div>
                </div>
              </motion.div>
            )}
          </AnimatePresence>

          <AnimatePresence initial={false}>
            {error && (
              <motion.div
                key="login-error"
                initial={{ opacity: 0, y: -4 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -4 }}
                transition={{ duration: 0.16, ease: 'easeOut' }}
                role="alert"
                className="text-xs rounded border px-3 py-2"
                style={{
                  color: 'var(--hmg-danger)',
                  borderColor: 'var(--hmg-danger)',
                  backgroundColor: 'var(--hmg-well)',
                }}
              >
                {error}
              </motion.div>
            )}
          </AnimatePresence>

          <motion.button
            type="submit"
            disabled={submitting}
            whileTap={{ scale: 0.985 }}
            className="w-full h-10 px-3 rounded text-xs font-medium inline-flex items-center justify-center gap-2 disabled:opacity-60 transition-opacity"
            style={{
              backgroundColor: 'var(--hmg-cta-bg)',
              color: 'var(--hmg-cta-fg)',
            }}
          >
            {submitting && (
              <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={2} />
            )}
            <span>{submitting ? 'Signing in...' : 'Sign In'}</span>
          </motion.button>
        </form>

        <div
          className="px-6 py-2.5 border-t text-[10px] font-mono-tech flex items-center justify-between"
          style={{
            backgroundColor: 'var(--hmg-well)',
            borderColor: 'var(--hmg-border)',
            color: 'var(--hmg-text-muted)',
          }}
        >
          <span>DPDP Act 2023 · Local-Only</span>
          <span>Zero Cookies</span>
        </div>
      </motion.div>
    </div>
  )
}
