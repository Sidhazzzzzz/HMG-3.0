import { useEffect, useMemo, useState } from 'react'
import {
  Check,
  ChevronLeft,
  ChevronRight,
  Copy,
  Download,
  Pause,
  Play,
  X,
} from 'lucide-react'
import { AnimatePresence, motion } from 'motion/react'
import { formatUtcTime, getRiskTierMeta, getStatusMeta } from '../api'
import { buildReplayState } from '../topology/buildTopologyModel'
import SlidingNumber from './SlidingNumber'

function IncidentInspectorContent({
  incident,
  loading,
  busyAction,
  onClose,
  onBlockDevice,
  onReleaseDevice,
  onDismissIncident,
  onExportIncident,
  onReplayStateChange,
}) {
  const [step, setStep] = useState(null)
  const [playing, setPlaying] = useState(false)
  const [copied, setCopied] = useState(false)

  const timeline = useMemo(() => {
    if (!incident || !Array.isArray(incident.timeline)) return []
    return incident.timeline
  }, [incident])

  const replaySteps = useMemo(() => {
    if (!incident || !Array.isArray(incident.replay_steps)) return []
    return incident.replay_steps
  }, [incident])

  const stepCount = Math.max(timeline.length, replaySteps.length)
  const effectiveStep =
    step === null
      ? Math.max(0, stepCount - 1)
      : Math.min(step, Math.max(0, stepCount - 1))

  useEffect(() => {
    if (!incident) return undefined
    function onKeyDown(event) {
      if (event.key === 'Escape') {
        event.preventDefault()
        onClose()
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [incident, onClose])

  useEffect(() => {
    if (!playing || stepCount === 0) return undefined
    const timer = setInterval(() => {
      setStep((prev) => {
        const current = prev === null ? 0 : prev
        if (current >= stepCount - 1) {
          setPlaying(false)
          return current
        }
        return current + 1
      })
    }, 900)
    return () => clearInterval(timer)
  }, [playing, stepCount])

  useEffect(() => {
    if (!onReplayStateChange) return undefined
    if (timeline.length === 0) {
      onReplayStateChange(null)
      return undefined
    }
    onReplayStateChange(
      buildReplayState({
        incident,
        timeline,
        eventIndex: effectiveStep,
        playing,
      }),
    )
    return undefined
  }, [onReplayStateChange, incident, timeline, effectiveStep, playing])

  useEffect(() => {
    return () => {
      onReplayStateChange?.(null)
    }
  }, [onReplayStateChange])

  // Directly consume backend-computed per-step score and MITRE tags.
  const currentReplay = replaySteps[effectiveStep] || null
  const stepScore = currentReplay
    ? currentReplay.cumulative_score
    : incident?.risk_score ?? 0
  const activeMitreIds = useMemo(() => {
    if (!currentReplay || !Array.isArray(currentReplay.mitre_tags)) {
      return new Set()
    }
    return new Set(currentReplay.mitre_tags.map((t) => t.id))
  }, [currentReplay])

  const sshTranscript = useMemo(() => {
    const lines = []
    for (const ev of timeline) {
      if (ev.event_type === 'ssh_login_attempt') {
        lines.push(
          `[${formatUtcTime(ev.timestamp)}] AUTH user=${ev.details?.username || 'unknown'} password=[REDACTED len=${ev.details?.password_length ?? '?'}]`,
        )
      } else if (ev.event_type === 'ssh_command') {
        lines.push(`root@clinic-nas:~# ${ev.details?.command || ''}`)
      }
    }
    return lines.join('\n')
  }, [timeline])

  async function handleCopyTranscript() {
    if (!sshTranscript) return
    try {
      await navigator.clipboard.writeText(sshTranscript)
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    } catch {
      // Ignore clipboard failures in restricted contexts.
    }
  }

  return (
    <motion.div
      key="inspector-backdrop"
      initial={{ opacity: 0 }}
      animate={{ opacity: 1 }}
      exit={{ opacity: 0 }}
      transition={{ duration: 0.14 }}
      className="fixed inset-0 z-40 bg-black/45 flex justify-end"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label={`Incident ${incident.id} inspector`}
    >
          <motion.aside
            key="inspector-drawer"
            initial={{ x: '100%' }}
            animate={{ x: 0 }}
            exit={{ x: '100%' }}
            transition={{ duration: 0.2, ease: 'easeOut' }}
            className="w-full max-w-2xl h-full border-l flex flex-col"
            style={{
              backgroundColor: 'var(--hmg-surface)',
              borderColor: 'var(--hmg-border)',
              color: 'var(--hmg-text-primary)',
            }}
            onClick={(e) => e.stopPropagation()}
          >
            {/* Header */}
            <div
              className="px-5 h-12 border-b flex items-center justify-between gap-3 shrink-0"
              style={{ borderColor: 'var(--hmg-border)' }}
            >
              <div className="flex items-center gap-2 min-w-0">
                <span className="font-mono-tech text-xs font-semibold">
                  INC-{incident.id}
                </span>
                <span
                  className="font-mono-tech text-xs truncate"
                  style={{ color: 'var(--hmg-text-secondary)' }}
                >
                  {incident.source_ip} · {incident.friendly_name}
                </span>
              </div>
              <button
                type="button"
                aria-label="Close inspector"
                onClick={onClose}
                className="h-8 w-8 rounded border flex items-center justify-center shrink-0"
                style={{
                  borderColor: 'var(--hmg-border)',
                  color: 'var(--hmg-text-secondary)',
                }}
              >
                <X className="w-4 h-4" strokeWidth={1.75} />
              </button>
            </div>

            {/* Body */}
            <div className="flex-1 overflow-y-auto p-5 space-y-5">
              {/* Status & Quick Actions */}
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={`font-mono-tech text-[11px] font-medium px-2 py-0.5 rounded ${getStatusMeta(incident.status).pillClass}`}
                  >
                    {getStatusMeta(incident.status).socLabel}
                  </span>
                  {(incident.status === 'auto_quarantined' ||
                    incident.status === 'quarantined') && (
                    <span
                      className="font-mono-tech text-[10px] px-2 py-0.5 rounded border"
                      style={{
                        borderColor:
                          incident.enforced === true
                            ? 'var(--hmg-danger)'
                            : 'var(--hmg-warn)',
                        color:
                          incident.enforced === true
                            ? 'var(--hmg-danger)'
                            : 'var(--hmg-warn)',
                        backgroundColor: 'var(--hmg-well)',
                      }}
                    >
                      {incident.enforced === true
                        ? 'ENFORCED'
                        : incident.enforced === null
                          ? 'UNKNOWN'
                          : 'BLOCK ENDED'}
                    </span>
                  )}
                  <span
                    className={`font-mono-tech text-[11px] font-medium px-2 py-0.5 rounded ${getRiskTierMeta(incident.risk_tier).pillClass}`}
                  >
                    {getRiskTierMeta(incident.risk_tier).label}
                  </span>
                </div>

                <div className="flex flex-wrap items-center gap-1.5">
                  {(incident.status === 'auto_quarantined' ||
                    incident.status === 'quarantined') &&
                  incident.enforced !== false ? (
                    <motion.button
                      type="button"
                      whileTap={{ scale: 0.985 }}
                      disabled={busyAction === `release:${incident.source_ip}`}
                      onClick={() => onReleaseDevice(incident.source_ip)}
                      className="px-2.5 py-1 text-xs font-medium rounded border"
                      style={{
                        borderColor: 'var(--hmg-border-strong)',
                        color: 'var(--hmg-text-primary)',
                      }}
                    >
                      Unblock
                    </motion.button>
                  ) : (
                    <motion.button
                      type="button"
                      whileTap={{ scale: 0.985 }}
                      disabled={busyAction === `block:${incident.source_ip}`}
                      onClick={() => onBlockDevice(incident.source_ip)}
                      className="px-2.5 py-1 text-xs font-medium rounded"
                      style={{
                        backgroundColor: 'var(--hmg-cta-bg)',
                        color: 'var(--hmg-cta-fg)',
                      }}
                    >
                      Block Device
                    </motion.button>
                  )}

                  {incident.status === 'pending_approval' && (
                    <button
                      type="button"
                      disabled={busyAction === `dismiss:${incident.id}`}
                      onClick={() => onDismissIncident(incident.id)}
                      className="px-2.5 py-1 text-xs font-medium rounded border"
                      style={{
                        borderColor: 'var(--hmg-border)',
                        color: 'var(--hmg-text-secondary)',
                      }}
                    >
                      Dismiss
                    </button>
                  )}
                </div>
              </div>

              {/* Backend-Driven Attack Replay Scrubber */}
              <section
                className="border rounded p-4 space-y-3"
                style={{
                  backgroundColor: 'var(--hmg-well)',
                  borderColor: 'var(--hmg-border)',
                }}
              >
                <div className="flex items-center justify-between gap-2">
                  <h3
                    className="text-[11px] font-mono-tech uppercase tracking-wider"
                    style={{ color: 'var(--hmg-text-muted)' }}
                  >
                    Attack Replay Scrubber
                  </h3>
                  <div className="flex items-center gap-2 text-xs">
                    <span style={{ color: 'var(--hmg-text-muted)' }}>
                      Cumulative Risk:
                    </span>
                    <SlidingNumber
                      value={stepScore}
                      className="text-sm font-semibold"
                    />
                    <span
                      className="font-mono-tech text-[11px]"
                      style={{ color: 'var(--hmg-text-muted)' }}
                    >
                      / 100
                    </span>
                  </div>
                </div>

                <div
                  className="h-1.5 w-full rounded-sm overflow-hidden"
                  style={{ backgroundColor: 'var(--hmg-border)' }}
                >
                  <div
                    className="h-full transition-all duration-200"
                    style={{
                      width: `${Math.min(100, stepScore)}%`,
                      backgroundColor:
                        stepScore >= 70
                          ? 'var(--hmg-danger)'
                          : stepScore >= 40
                            ? 'var(--hmg-warn)'
                            : 'var(--hmg-safe)',
                    }}
                  />
                </div>

                {loading ? (
                  <p className="text-xs" style={{ color: 'var(--hmg-text-muted)' }}>
                    Loading event timeline...
                  </p>
                ) : stepCount === 0 ? (
                  <p className="text-xs" style={{ color: 'var(--hmg-text-muted)' }}>
                    No events in correlated window.
                  </p>
                ) : (
                  <>
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          aria-label={playing ? 'Pause replay' : 'Play replay'}
                          onClick={() => {
                            if (!playing && effectiveStep >= stepCount - 1) {
                              setStep(0)
                            }
                            setPlaying((p) => !p)
                          }}
                          className="h-7 px-2.5 rounded border text-xs inline-flex items-center gap-1"
                          style={{
                            backgroundColor: 'var(--hmg-surface)',
                            borderColor: 'var(--hmg-border)',
                          }}
                        >
                          {playing ? (
                            <Pause className="w-3 h-3" />
                          ) : (
                            <Play className="w-3 h-3" />
                          )}
                          <span>{playing ? 'Pause' : 'Play'}</span>
                        </button>
                        <button
                          type="button"
                          aria-label="Previous event"
                          disabled={effectiveStep === 0}
                          onClick={() => {
                            setPlaying(false)
                            setStep(Math.max(0, effectiveStep - 1))
                          }}
                          className="h-7 w-7 rounded border flex items-center justify-center disabled:opacity-40"
                          style={{
                            backgroundColor: 'var(--hmg-surface)',
                            borderColor: 'var(--hmg-border)',
                          }}
                        >
                          <ChevronLeft className="w-3.5 h-3.5" />
                        </button>
                        <button
                          type="button"
                          aria-label="Next event"
                          disabled={effectiveStep >= stepCount - 1}
                          onClick={() => {
                            setPlaying(false)
                            setStep(Math.min(stepCount - 1, effectiveStep + 1))
                          }}
                          className="h-7 w-7 rounded border flex items-center justify-center disabled:opacity-40"
                          style={{
                            backgroundColor: 'var(--hmg-surface)',
                            borderColor: 'var(--hmg-border)',
                          }}
                        >
                          <ChevronRight className="w-3.5 h-3.5" />
                        </button>
                      </div>
                      <span
                        className="font-mono-tech text-[11px]"
                        style={{ color: 'var(--hmg-text-muted)' }}
                      >
                        Step {effectiveStep + 1} / {stepCount}
                      </span>
                    </div>

                    <input
                      type="range"
                      min={0}
                      max={Math.max(0, stepCount - 1)}
                      value={effectiveStep}
                      aria-label="Scrub correlated attack steps"
                      onChange={(e) => {
                        setPlaying(false)
                        setStep(Number(e.target.value))
                      }}
                      className="w-full cursor-pointer"
                    />

                    <div
                      className="p-2.5 rounded border font-mono-tech text-[11px] flex flex-wrap items-center justify-between gap-2"
                      style={{
                        backgroundColor: 'var(--hmg-surface)',
                        borderColor: 'var(--hmg-border)',
                      }}
                    >
                      <span>
                        {timeline[effectiveStep]?.honeypot_service || 'event'} ·{' '}
                        {timeline[effectiveStep]?.event_type ||
                          currentReplay?.risk_tier}
                      </span>
                      <span style={{ color: 'var(--hmg-text-muted)' }}>
                        {formatUtcTime(
                          timeline[effectiveStep]?.timestamp ||
                            currentReplay?.timestamp,
                        )}
                      </span>
                    </div>

                    <div className="flex flex-wrap gap-1.5">
                      {(incident.mitre_tags || []).map((tag) => {
                        const activeAtStep = activeMitreIds.has(tag.id)
                        return (
                          <span
                            key={tag.id}
                            className="font-mono-tech text-[10px] px-2 py-0.5 rounded border transition-colors"
                            style={{
                              borderColor: activeAtStep
                                ? 'var(--hmg-danger)'
                                : 'var(--hmg-border)',
                              color: activeAtStep
                                ? 'var(--hmg-danger)'
                                : 'var(--hmg-text-muted)',
                              backgroundColor: 'var(--hmg-surface)',
                            }}
                          >
                            {tag.id} · {tag.tactic}
                          </span>
                        )
                      })}
                    </div>
                  </>
                )}
              </section>

              {/* Risk Math Breakdown */}
              <section className="space-y-2">
                <h3
                  className="text-[11px] font-mono-tech uppercase tracking-wider"
                  style={{ color: 'var(--hmg-text-muted)' }}
                >
                  Risk Math Breakdown
                </h3>
                <div
                  className="border rounded divide-y"
                  style={{ borderColor: 'var(--hmg-border)' }}
                >
                  {(incident.risk_breakdown || []).map((rule) => (
                    <div
                      key={rule.rule_id}
                      className="px-3.5 py-2.5 flex items-start justify-between gap-3 text-xs border-b last:border-b-0"
                      style={{ borderColor: 'var(--hmg-border)' }}
                    >
                      <div className="space-y-0.5">
                        <div className="font-mono-tech text-[11px] font-medium">
                          {rule.rule_id}{' '}
                          <span style={{ color: 'var(--hmg-warn)' }}>
                            {rule.mitre_id}
                          </span>
                        </div>
                        <div style={{ color: 'var(--hmg-text-secondary)' }}>
                          {rule.reason}
                        </div>
                      </div>
                      <span
                        className="font-mono-tech text-xs font-semibold shrink-0"
                        style={{ color: 'var(--hmg-danger)' }}
                      >
                        +{rule.points}
                      </span>
                    </div>
                  ))}
                </div>
              </section>

              {/* Decoy SSH Session Replay */}
              {sshTranscript && (
                <section className="space-y-2">
                  <div className="flex items-center justify-between">
                    <h3
                      className="text-[11px] font-mono-tech uppercase tracking-wider"
                      style={{ color: 'var(--hmg-text-muted)' }}
                    >
                      Decoy SSH Session Replay
                    </h3>
                    <button
                      type="button"
                      onClick={handleCopyTranscript}
                      aria-label="Copy SSH transcript"
                      className="h-7 px-2 rounded border text-[11px] font-mono-tech inline-flex items-center gap-1"
                      style={{
                        borderColor: 'var(--hmg-border)',
                        color: 'var(--hmg-text-secondary)',
                      }}
                    >
                      {copied ? (
                        <>
                          <Check className="w-3 h-3" />
                          <span>Copied</span>
                        </>
                      ) : (
                        <>
                          <Copy className="w-3 h-3" />
                          <span>Copy</span>
                        </>
                      )}
                    </button>
                  </div>
                  <pre
                    className="rounded border p-3.5 font-mono-tech text-[11px] leading-relaxed overflow-x-auto whitespace-pre-wrap break-words"
                    style={{
                      backgroundColor: 'var(--hmg-terminal-bg)',
                      borderColor: 'var(--hmg-terminal-border)',
                      color: 'var(--hmg-terminal-fg)',
                    }}
                  >
                    {sshTranscript}
                  </pre>
                </section>
              )}

              {/* Exports */}
              <section className="space-y-2">
                <h3
                  className="text-[11px] font-mono-tech uppercase tracking-wider"
                  style={{ color: 'var(--hmg-text-muted)' }}
                >
                  Exports
                </h3>
                <div className="flex flex-wrap gap-2">
                  {[
                    { format: 'stix', label: 'STIX 2.1 (.stix.json)' },
                    { format: 'blocklist', label: 'Blocklist (.txt)' },
                    { format: 'brief', label: 'Owner Brief (.html)' },
                  ].map(({ format, label }) => (
                    <motion.button
                      key={format}
                      type="button"
                      whileTap={{ scale: 0.985 }}
                      disabled={busyAction === `export:${incident.id}:${format}`}
                      onClick={() => onExportIncident(incident.id, format)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-mono-tech rounded border disabled:opacity-50"
                      style={{
                        borderColor: 'var(--hmg-border-strong)',
                        backgroundColor: 'var(--hmg-well)',
                        color: 'var(--hmg-text-primary)',
                      }}
                    >
                      <Download className="w-3.5 h-3.5" strokeWidth={1.75} />
                      <span>{label}</span>
                    </motion.button>
                  ))}
                </div>
              </section>
            </div>
          </motion.aside>
        </motion.div>
  )
}

export default function IncidentInspector(props) {
  const { incident } = props
  return (
    <AnimatePresence>
      {incident && (
        <IncidentInspectorContent key={incident.id} {...props} />
      )}
    </AnimatePresence>
  )
}
