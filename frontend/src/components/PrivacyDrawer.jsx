import { useEffect } from 'react'
import { X } from 'lucide-react'
import { AnimatePresence, motion } from 'motion/react'

export default function PrivacyDrawer({ open, onClose }) {
  useEffect(() => {
    if (!open) return undefined
    function onKeyDown(event) {
      if (event.key === 'Escape') {
        event.preventDefault()
        onClose()
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [open, onClose])

  return (
    <AnimatePresence>
      {open && (
        <motion.div
          key="privacy-backdrop"
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: 0.16, ease: 'easeOut' }}
          className="fixed inset-0 z-50 bg-black/50 flex justify-end"
          onClick={onClose}
          role="dialog"
          aria-modal="true"
          aria-label="Privacy and DPDP Act 2023 Notice"
        >
          <motion.aside
            key="privacy-panel"
            initial={{ x: '100%' }}
            animate={{ x: 0 }}
            exit={{ x: '100%' }}
            transition={{ duration: 0.2, ease: 'easeOut' }}
            className="w-full max-w-lg h-full border-l flex flex-col"
            style={{
              backgroundColor: 'var(--hmg-surface)',
              borderColor: 'var(--hmg-border)',
              color: 'var(--hmg-text-primary)',
            }}
            onClick={(e) => e.stopPropagation()}
          >
            <div
              className="px-5 h-12 border-b flex items-center justify-between shrink-0"
              style={{ borderColor: 'var(--hmg-border)' }}
            >
              <h2 className="text-sm font-semibold tracking-tight">
                Privacy, DPDP Act 2023 &amp; Operator Terms
              </h2>
              <button
                type="button"
                aria-label="Close privacy notice"
                onClick={onClose}
                className="h-8 w-8 rounded flex items-center justify-center border"
                style={{
                  borderColor: 'var(--hmg-border)',
                  color: 'var(--hmg-text-secondary)',
                }}
              >
                <X className="w-4 h-4" strokeWidth={1.75} />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto p-5 space-y-6 text-xs leading-relaxed">
              <section className="space-y-2">
                <h3
                  className="text-[11px] font-mono-tech uppercase tracking-wider"
                  style={{ color: 'var(--hmg-text-muted)' }}
                >
                  India DPDP Act 2023 / Rules 2025 — Data Minimization
                </h3>
                <p style={{ color: 'var(--hmg-text-secondary)' }}>
                  HMG 3.0 processes strictly necessary local network security
                  telemetry for legitimate threat containment. No patient records,
                  personal identities, or raw passwords are collected or stored.
                </p>
                <div
                  className="border rounded overflow-hidden"
                  style={{ borderColor: 'var(--hmg-border)' }}
                >
                  <table className="w-full border-collapse text-left text-[11px]">
                    <thead>
                      <tr
                        className="border-b"
                        style={{
                          backgroundColor: 'var(--hmg-well)',
                          borderColor: 'var(--hmg-border)',
                          color: 'var(--hmg-text-muted)',
                        }}
                      >
                        <th className="px-3 py-2 font-medium">Data Element</th>
                        <th className="px-3 py-2 font-medium">Purpose</th>
                        <th className="px-3 py-2 font-medium">Storage</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y" style={{ borderColor: 'var(--hmg-border)' }}>
                      {[
                        ['LAN IPv4 & MAC', 'Identify & isolate threats', 'Local SQLite'],
                        ['Decoy Telemetry', 'Correlate probe sequences', 'Local SQLite'],
                        ['Submitted Passwords', 'Redacted immediately (length only)', 'Never stored'],
                        ['Audit Hash Chain', 'Tamper-evident accountability', 'Append-only'],
                      ].map(([elem, purpose, store]) => (
                        <tr
                          key={elem}
                          className="border-b last:border-b-0"
                          style={{ borderColor: 'var(--hmg-border)' }}
                        >
                          <td className="px-3 py-2 font-medium">{elem}</td>
                          <td className="px-3 py-2" style={{ color: 'var(--hmg-text-secondary)' }}>
                            {purpose}
                          </td>
                          <td className="px-3 py-2 font-mono-tech">{store}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>

              <section className="space-y-2">
                <h3
                  className="text-[11px] font-mono-tech uppercase tracking-wider"
                  style={{ color: 'var(--hmg-text-muted)' }}
                >
                  Local-Only · Zero Tracking · Zero Cookies
                </h3>
                <ul
                  className="space-y-1.5 list-disc pl-4"
                  style={{ color: 'var(--hmg-text-secondary)' }}
                >
                  <li>All databases and audit logs stay on the local gateway host.</li>
                  <li>Zero third-party analytics, telemetry pixels, or external CDNs.</li>
                  <li>
                    Zero tracking cookies; authentication uses a short-lived signed
                    token stored solely in browser <code className="font-mono-tech">sessionStorage</code>.
                  </li>
                </ul>
              </section>

              <section className="space-y-2">
                <h3
                  className="text-[11px] font-mono-tech uppercase tracking-wider"
                  style={{ color: 'var(--hmg-text-muted)' }}
                >
                  Operator Terms of Use
                </h3>
                <p style={{ color: 'var(--hmg-text-secondary)' }}>
                  Authorized clinic staff and security analysts may operate HMG 3.0
                  only on networks they own or have explicit written authorization
                  to defend. Quarantine actions are recorded immutably with the
                  authenticated actor identifier and SHA-256 chain hash.
                </p>
              </section>
            </div>
          </motion.aside>
        </motion.div>
      )}
    </AnimatePresence>
  )
}
