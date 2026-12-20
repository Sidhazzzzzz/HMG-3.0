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
    if (target) {
      target.focus()
    }
  }, [tab])

  function handleTabSwitch(nextTab) {
    if (nextTab === tab) return
    setTab(nextTab)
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
    <div className="min-h-screen bg-[#090a0d] text-[#edf0f5] flex items-center justify-center px-4 py-10 font-sans-ui">
      <motion.div
        key={shakeCount}
        initial={shakeCount > 0 ? { x: 0 } : { opacity: 0, y: 8 }}
        animate={
          shakeCount > 0
            ? { x: [0, -6, 6, -4, 4, 0] }
            : { opacity: 1, y: 0 }
        }
        transition={
          shakeCount > 0
            ? { duration: 0.24, ease: 'easeOut' }
            : { duration: 0.2, ease: 'easeOut' }
        }
        className="w-full max-w-sm bg-[#101217] border border-[#222631] border-t-[#343b4c] rounded-lg overflow-hidden"
      >
        {/* Header */}
        <div className="px-6 pt-6 pb-4 border-b border-[#222631] flex items-center justify-between">
          <div className="flex items-center gap-2">
            <span className="text-base font-semibold tracking-tight text-[#edf0f5]">
              HMG
            </span>
            <span className="font-mono-tech text-[11px] text-[#8b93a7] bg-[#090a0d] border border-[#222631] rounded px-1.5 py-0.5 leading-none">
              v3.0
            </span>
          </div>
          <span className="inline-flex items-center gap-1.5 font-mono-tech text-[11px] text-[#22c55e]">
            <ShieldCheck className="w-3.5 h-3.5" strokeWidth={1.75} />
            Control Plane
          </span>
        </div>

        {/* Role Tabs with shared-element sliding indicator */}
        <div
          role="tablist"
          aria-label="Sign in role"
          className="p-1.5 bg-[#090a0d] border-b border-[#222631] grid grid-cols-2 gap-1"
        >
          {[
            { id: 'owner', label: 'Clinic Owner (PIN)' },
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
                className={`relative px-3 py-1.5 text-xs font-medium rounded transition-colors ${
                  active ? 'text-[#edf0f5]' : 'text-[#8b93a7] hover:text-[#edf0f5]'
                }`}
              >
                {active && (
                  <motion.span
                    layoutId="login-role-tab"
                    transition={TAB_SPRING}
                    className="absolute inset-0 rounded bg-[#171a21] border border-[#222631]"
                  />
                )}
                <span className="relative z-10">{item.label}</span>
              </button>
            )
          })}
        </div>

        {/* Animated Form Body */}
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
                  className="block text-xs font-medium text-[#8b93a7]"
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
                    placeholder="Enter 4-digit PIN"
                    value={pin}
                    onChange={handleFieldChange(setPin)}
                    required
                    className="w-full h-10 font-mono-tech text-sm tracking-widest bg-[#090a0d] border border-[#222631] rounded pl-3 pr-11 text-[#edf0f5] placeholder:text-[#565e70] placeholder:tracking-normal focus:outline-none focus:border-[#8b93a7] transition-colors"
                  />
                  <button
                    type="button"
                    tabIndex={-1}
                    aria-label={showPin ? 'Hide PIN' : 'Show PIN'}
                    onClick={() => setShowPin((prev) => !prev)}
                    className="h-10 w-10 flex items-center justify-center absolute right-0 top-0 text-[#8b93a7] hover:text-[#edf0f5] transition-colors"
                  >
                    {showPin ? (
                      <EyeOff className="w-4 h-4" strokeWidth={1.75} />
                    ) : (
                      <Eye className="w-4 h-4" strokeWidth={1.75} />
                    )}
                  </button>
                </div>
                <p className="text-[11px] text-[#565e70]">
                  Plain-English incident view with 1-click Block / Undo controls.
                </p>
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
                    className="block text-xs font-medium text-[#8b93a7]"
                  >
                    Username
                  </label>
                  <input
                    ref={usernameInputRef}
                    id="analyst-user"
                    type="text"
                    autoComplete="username"
                    placeholder="analyst"
                    value={username}
                    onChange={handleFieldChange(setUsername)}
                    required
                    className="w-full h-10 font-mono-tech text-sm bg-[#090a0d] border border-[#222631] rounded px-3 text-[#edf0f5] placeholder:text-[#565e70] focus:outline-none focus:border-[#8b93a7] transition-colors"
                  />
                </div>

                <div className="space-y-1.5">
                  <label
                    htmlFor="analyst-pass"
                    className="block text-xs font-medium text-[#8b93a7]"
                  >
                    Password
                  </label>
                  <div className="relative">
                    <input
                      id="analyst-pass"
                      type={showPassword ? 'text' : 'password'}
                      autoComplete="current-password"
                      placeholder="Enter password"
                      value={password}
                      onChange={handleFieldChange(setPassword)}
                      required
                      className="w-full h-10 font-mono-tech text-sm bg-[#090a0d] border border-[#222631] rounded pl-3 pr-11 text-[#edf0f5] placeholder:text-[#565e70] focus:outline-none focus:border-[#8b93a7] transition-colors"
                    />
                    <button
                      type="button"
                      tabIndex={-1}
                      aria-label={showPassword ? 'Hide password' : 'Show password'}
                      onClick={() => setShowPassword((prev) => !prev)}
                      className="h-10 w-10 flex items-center justify-center absolute right-0 top-0 text-[#8b93a7] hover:text-[#edf0f5] transition-colors"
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
                className="text-xs text-[#ef4444] bg-[rgba(239,68,68,0.10)] border border-[rgba(239,68,68,0.28)] rounded px-3 py-2"
              >
                {error}
              </motion.div>
            )}
          </AnimatePresence>

          <motion.button
            type="submit"
            disabled={submitting}
            whileTap={{ scale: 0.985 }}
            className="w-full h-10 px-3 rounded text-xs font-medium bg-[#edf0f5] text-[#090a0d] hover:bg-white transition-colors disabled:opacity-60 inline-flex items-center justify-center gap-2"
          >
            {submitting && (
              <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={2} />
            )}
            <span>{submitting ? 'Signing in...' : 'Sign In'}</span>
          </motion.button>
        </form>

        {/* Subtle lab hint footer */}
        <div
          className="px-6 py-2.5 bg-[#090a0d] border-t border-[#222631] flex items-center justify-between text-[10px] font-mono-tech text-[#565e70]"
          title="Override via HMG_OWNER_PIN, HMG_ANALYST_USER, and HMG_ANALYST_PASSWORD"
        >
          <span>PIN default: 1234</span>
          <span>Analyst: analyst</span>
        </div>
      </motion.div>
    </div>
  )
}
