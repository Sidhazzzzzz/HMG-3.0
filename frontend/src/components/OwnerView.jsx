import { useEffect, useMemo, useState } from 'react'
import {
  ArrowRight,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Download,
  Pause,
  Play,
  ShieldCheck,
} from 'lucide-react'
import { AnimatePresence, motion } from 'motion/react'
import { deriveProtocolTags, fetchIncidentDetail, formatRelativeTime } from '../api'
import { buildReplayState } from '../topology/buildTopologyModel'
import SlidingNumber from './SlidingNumber'
import TopologyView from './TopologyView'

function getOwnerIncidentPresentation(incident) {
  const isQuarantineStatus =
    incident.status === 'auto_quarantined' || incident.status === 'quarantined'
  const blockEnded = isQuarantineStatus && incident.enforced === false
  const unknownState = isQuarantineStatus && incident.enforced === null

  if (unknownState) {
    return {
      label: 'Firewall state unknown',
      color: 'var(--hmg-warn)',
      gateLabel: 'STATE UNKNOWN',
      targetLabel: 'Review needed',
      targetColor: 'var(--hmg-warn)',
      blockEnded: false,
      unknownState: true,
      activelyBlocked: false,
      isPending: false,
      isResolved: false,
    }
  }
  if (blockEnded) {
    return {
      label: 'Block ended',
      color: 'var(--hmg-warn)',
      gateLabel: 'BLOCK EXPIRED',
      targetLabel: 'Review needed',
      targetColor: 'var(--hmg-warn)',
      blockEnded: true,
      unknownState: false,
      activelyBlocked: false,
      isPending: false,
      isResolved: false,
    }
  }
  if (incident.status === 'auto_quarantined') {
    return {
      label: 'Blocked Automatically',
      color: 'var(--hmg-danger)',
      gateLabel: 'STOPPED BY HMG',
      targetLabel: 'Access blocked',
      targetColor: 'var(--hmg-safe)',
      blockEnded: false,
      unknownState: false,
      activelyBlocked: true,
      isPending: false,
      isResolved: false,
    }
  }
  if (incident.status === 'quarantined') {
    return {
      label: 'Blocked by Staff',
      color: 'var(--hmg-danger)',
      gateLabel: 'STOPPED BY STAFF',
      targetLabel: 'Access blocked',
      targetColor: 'var(--hmg-safe)',
      blockEnded: false,
      unknownState: false,
      activelyBlocked: true,
      isPending: false,
      isResolved: false,
    }
  }
  if (incident.status === 'pending_approval') {
    return {
      label: 'Needs Your Review',
      color: 'var(--hmg-warn)',
      gateLabel: 'AWAITING REVIEW',
      targetLabel: 'Review needed',
      targetColor: 'var(--hmg-warn)',
      blockEnded: false,
      unknownState: false,
      activelyBlocked: false,
      isPending: true,
      isResolved: false,
    }
  }
  if (incident.status === 'released') {
    return {
      label: 'Access Restored',
      color: 'var(--hmg-safe)',
      gateLabel: 'UNBLOCKED',
      targetLabel: 'Access restored',
      targetColor: 'var(--hmg-text-secondary)',
      blockEnded: false,
      unknownState: false,
      activelyBlocked: false,
      isPending: false,
      isResolved: true,
    }
  }
  return {
    label: 'Dismissed',
    color: 'var(--hmg-text-muted)',
    gateLabel: 'DISMISSED',
    targetLabel: 'Closed',
    targetColor: 'var(--hmg-text-muted)',
    blockEnded: false,
    unknownState: false,
    activelyBlocked: false,
    isPending: false,
    isResolved: true,
  }
}

function translateRuleChips(incident) {
  if (Array.isArray(incident?.behavior_chips) && incident.behavior_chips.length > 0) {
    return incident.behavior_chips
  }
  const chips = []
  const ruleIds = new Set((incident.risk_breakdown || []).map((r) => r.rule_id))
  if (ruleIds.has('http_sensitive_path') || ruleIds.has('http_multiple_probes')) {
    chips.push('Probed Admin Login')
  }
  if (ruleIds.has('ssh_login_attempt') || ruleIds.has('ssh_post_login_recon')) {
    chips.push('Tried Remote Control')
  }
  if (ruleIds.has('smb_share_probe')) {
    chips.push('Searched Shared Folders')
  }
  if (ruleIds.has('redis_destructive_command')) {
    chips.push('Tried to Wipe or Reconfigure Database')
  } else if (ruleIds.has('redis_probe')) {
    chips.push('Probed Internal Database')
  }
  if (chips.length === 0) {
    chips.push('Checked Decoy Portal')
  }
  return chips
}

function translateEventPlain(ev) {
  const svc = String(ev.honeypot_service || '')
  const type = String(ev.event_type || '')
  if (type === 'connect_only') {
    return 'Briefly checked whether a decoy port was open without sending commands.'
  }
  if (type === 'ssh_login_attempt') {
    return 'Tried to sign in with remote-control access on a decoy device.'
  }
  if (type === 'ssh_command') {
    return 'Attempted to run a discovery or download command inside the decoy trap.'
  }
  if (svc === 'http_decoy' || type.startsWith('http_')) {
    return 'Tried to open a restricted clinic admin page on the decoy portal.'
  }
  if (svc === 'smb_decoy' || type === 'smb_probe') {
    return 'Searched for shared billing folders across the office network.'
  }
  if (svc === 'redis_decoy' || type === 'redis_probe') {
    return 'Probed the internal cache database service.'
  }
  return 'Unusual activity touched an HMG decoy trap.'
}

function OwnerReplayScrubber({ incident, activelyBlocked, onReplayStateChange }) {
  const incidentId = incident.id
  const [expanded, setExpanded] = useState(false)
  const [timeline, setTimeline] = useState(null)
  const [step, setStep] = useState(0)
  const [playing, setPlaying] = useState(false)
  const [loading, setLoading] = useState(false)

  useEffect(() => {
    if (!expanded || timeline !== null) return
    let cancelled = false
    fetchIncidentDetail(incidentId)
      .then((detail) => {
        if (!cancelled) {
          const replayable = (detail.timeline || []).filter(
            (ev) => ev?.event_type !== 'connect_only',
          )
          setTimeline(replayable)
          setStep(0)
        }
      })
      .catch(() => {
        if (!cancelled) setTimeline([])
      })
      .finally(() => {
        if (!cancelled) setLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [expanded, timeline, incidentId])

  useEffect(() => {
    if (!playing || !timeline || timeline.length === 0) return undefined
    const timer = setInterval(() => {
      setStep((prev) => {
        if (prev >= timeline.length - 1) {
          setPlaying(false)
          return prev
        }
        return prev + 1
      })
    }, 1100)
    return () => clearInterval(timer)
  }, [playing, timeline])

  useEffect(() => {
    if (!expanded || !onReplayStateChange) return undefined
    if (!timeline || timeline.length === 0) return undefined
    onReplayStateChange(
      buildReplayState({
        incident,
        timeline,
        eventIndex: step,
        playing,
      }),
    )
    return undefined
  }, [expanded, timeline, step, playing, incident, onReplayStateChange])

  const steps = timeline || []
  const current = steps[step]
  const isFinalBlocked = activelyBlocked && step === steps.length - 1

  return (
    <div className="pt-1">
      <button
        type="button"
        onClick={() => {
          setExpanded((prev) => {
            const next = !prev
            if (next && timeline === null) setLoading(true)
            if (!next) {
              setPlaying(false)
              onReplayStateChange?.(null)
            }
            return next
          })
        }}
        className="h-8 px-2.5 rounded border text-xs font-medium inline-flex items-center gap-1.5 transition-colors"
        style={{
          backgroundColor: 'var(--hmg-well)',
          borderColor: 'var(--hmg-border)',
          color: 'var(--hmg-text-primary)',
        }}
      >
        <Play className="w-3 h-3" strokeWidth={1.75} />
        <span>{expanded ? 'Hide replay' : 'Replay what happened'}</span>
      </button>

      <AnimatePresence initial={false}>
        {expanded && (
          <motion.div
            key="owner-scrubber"
            initial={{ opacity: 0, y: 4 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -4 }}
            transition={{ duration: 0.11, ease: 'easeOut' }}
            className="mt-2.5 p-3 rounded border space-y-2.5"
            style={{
              backgroundColor: 'var(--hmg-well)',
              borderColor: 'var(--hmg-border)',
            }}
          >
            {loading ? (
              <p className="text-xs" style={{ color: 'var(--hmg-text-muted)' }}>
                Loading timeline...
              </p>
            ) : steps.length === 0 ? (
              <p className="text-xs" style={{ color: 'var(--hmg-text-muted)' }}>
                No detailed steps recorded yet.
              </p>
            ) : (
              <>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      aria-label={playing ? 'Pause replay' : 'Play replay'}
                      onClick={() => {
                        if (!playing && step >= steps.length - 1) setStep(0)
                        setPlaying((p) => !p)
                      }}
                      className="h-7 px-2 rounded border text-xs inline-flex items-center gap-1"
                      style={{
                        backgroundColor: 'var(--hmg-surface)',
                        borderColor: 'var(--hmg-border)',
                        color: 'var(--hmg-text-primary)',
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
                      aria-label="Previous step"
                      disabled={step === 0}
                      onClick={() => {
                        setPlaying(false)
                        setStep((s) => Math.max(0, s - 1))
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
                      aria-label="Next step"
                      disabled={step >= steps.length - 1}
                      onClick={() => {
                        setPlaying(false)
                        setStep((s) => Math.min(steps.length - 1, s + 1))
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
                    Step {step + 1} of {steps.length}
                  </span>
                </div>

                <input
                  type="range"
                  min={0}
                  max={Math.max(0, steps.length - 1)}
                  value={step}
                  aria-label="Replay step"
                  onChange={(e) => {
                    setPlaying(false)
                    setStep(Number(e.target.value))
                  }}
                  className="w-full cursor-pointer"
                />

                <p className="text-xs leading-relaxed">
                  {translateEventPlain(current)}{' '}
                  {isFinalBlocked && (
                    <span
                      className="font-medium"
                      style={{ color: 'var(--hmg-safe)' }}
                    >
                      HMG stepped in and blocked access to billing records.
                    </span>
                  )}
                </p>
              </>
            )}
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  )
}

function OwnerIncidentCard({
  incident,
  busyAction,
  onBlockDevice,
  onRequestUnblock,
  onDismissIncident,
  onDownloadBrief,
  onReplayStateChange,
}) {
  const pres = getOwnerIncidentPresentation(incident)
  const displayName =
    incident.friendly_name || `Unknown Device (${incident.source_ip})`
  const chips = translateRuleChips(incident)
  const actionBusy =
    busyAction === `block:${incident.source_ip}` ||
    busyAction === `release:${incident.source_ip}` ||
    busyAction === `dismiss:${incident.id}`

  return (
    <motion.article
      key={incident.id}
      initial={{ opacity: 0, y: 4 }}
      animate={{ opacity: 1, y: 0 }}
      exit={{ opacity: 0, y: -4 }}
      transition={{ duration: 0.11, ease: 'easeOut' }}
      className="p-4 sm:p-5 space-y-3"
      style={{
        borderColor: 'var(--hmg-border)',
        borderLeftWidth: '2px',
        borderLeftColor: pres.color,
      }}
    >
      {/* Header Row */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2.5">
          <span className="text-sm font-semibold">{displayName}</span>
          <AnimatePresence mode="wait" initial={false}>
            <motion.span
              key={`${incident.status}-${incident.enforced}`}
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.11 }}
              className="inline-flex items-center gap-1.5 text-[11px] font-medium px-2 py-0.5 rounded border"
              style={{
                borderColor: 'var(--hmg-border)',
                color: pres.color,
                backgroundColor: 'var(--hmg-well)',
              }}
            >
              <span
                className="w-1.5 h-1.5 rounded-full"
                style={{ backgroundColor: pres.color }}
              />
              {pres.label}
            </motion.span>
          </AnimatePresence>
        </div>
        <span
          className="font-mono-tech text-[11px]"
          style={{ color: 'var(--hmg-text-muted)' }}
        >
          {formatRelativeTime(incident.last_seen)}
        </span>
      </div>

      {/* Tightened 3-Step Path Indicator (no redundant device name/status repeat) */}
      <div
        className="rounded border px-3 py-1.5 flex flex-wrap items-center gap-2 text-[11px]"
        style={{
          backgroundColor: 'var(--hmg-well)',
          borderColor: 'var(--hmg-border)',
        }}
      >
        <span style={{ color: 'var(--hmg-text-secondary)' }}>Activity Detected</span>
        <ArrowRight className="w-3 h-3" style={{ color: 'var(--hmg-text-muted)' }} />
        <span
          className="font-mono-tech text-[10px] font-semibold uppercase tracking-wide"
          style={{ color: pres.color }}
        >
          {pres.gateLabel}
        </span>
        <ArrowRight className="w-3 h-3" style={{ color: 'var(--hmg-text-muted)' }} />
        <span className="font-medium" style={{ color: pres.targetColor }}>
          Clinic Billing Server: {pres.targetLabel}
        </span>
      </div>

      {/* Plain-English Summary + Chips */}
      <p className="text-[14px] leading-relaxed">
        {incident.owner_summary || incident.reason}
      </p>

      <div className="flex flex-wrap gap-1.5">
        {chips.map((chip) => (
          <span
            key={chip}
            className="text-[11px] px-2 py-0.5 rounded border"
            style={{
              borderColor: 'var(--hmg-border)',
              color: 'var(--hmg-text-secondary)',
              backgroundColor: 'var(--hmg-well)',
            }}
          >
            {chip}
          </span>
        ))}
      </div>

      {/* Actions + Replay button */}
      <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
        <div className="flex flex-wrap items-center gap-2">
          {(pres.isPending || pres.blockEnded) && (
            <>
              <motion.button
                type="button"
                whileTap={{ scale: 0.985 }}
                disabled={actionBusy}
                onClick={() => onBlockDevice(incident.source_ip)}
                className="h-8 px-3 text-xs font-medium rounded disabled:opacity-50"
                style={{
                  backgroundColor: 'var(--hmg-cta-bg)',
                  color: 'var(--hmg-cta-fg)',
                }}
              >
                Block Device
              </motion.button>
              <motion.button
                type="button"
                whileTap={{ scale: 0.985 }}
                disabled={actionBusy}
                onClick={() => onDismissIncident(incident.id)}
                className="h-8 px-2.5 text-xs font-medium rounded border disabled:opacity-50"
                style={{
                  borderColor: 'var(--hmg-border)',
                  color: 'var(--hmg-text-secondary)',
                }}
              >
                Dismiss
              </motion.button>
            </>
          )}

          {pres.activelyBlocked && (
            <motion.button
              type="button"
              whileTap={{ scale: 0.985 }}
              disabled={actionBusy}
              onClick={() => onRequestUnblock(incident)}
              className="h-8 px-3 text-xs font-medium rounded border disabled:opacity-50"
              style={{
                borderColor: 'var(--hmg-border)',
                backgroundColor: 'transparent',
                color: 'var(--hmg-text-secondary)',
              }}
            >
              Unblock Device
            </motion.button>
          )}

          <motion.button
            type="button"
            whileTap={{ scale: 0.985 }}
            disabled={busyAction === `export:${incident.id}:brief`}
            onClick={() => onDownloadBrief(incident.id)}
            className="h-8 inline-flex items-center gap-1.5 px-2.5 text-xs font-medium rounded border disabled:opacity-50"
            style={{
              borderColor: 'var(--hmg-border)',
              color: 'var(--hmg-text-secondary)',
              backgroundColor: 'var(--hmg-well)',
            }}
          >
            <Download className="w-3.5 h-3.5" strokeWidth={1.75} />
            <span>Download Simple Report (.html)</span>
          </motion.button>
        </div>
      </div>

      {/* Crisp button-triggered step-by-step replay */}
      <OwnerReplayScrubber
        incident={incident}
        activelyBlocked={pres.activelyBlocked}
        onReplayStateChange={onReplayStateChange}
      />
    </motion.article>
  )
}

export default function OwnerView({
  incidents = [],
  devices = [],
  section = 'overview',
  autoBlockEnabled = true,
  togglingAutoBlock = false,
  busyAction,
  onRequestToggleAutoBlock,
  onBlockDevice,
  onRequestUnblock,
  onDismissIncident,
  onDownloadBrief,
}) {
  const [resolvedOpen, setResolvedOpen] = useState(false)
  const [selectedIp, setSelectedIp] = useState(null)
  const [selectedProtocol, setSelectedProtocol] = useState(null)
  const [replayState, setReplayState] = useState(null)

  const matchesFilter = (inc) => {
    if (selectedIp && inc.source_ip !== selectedIp) return false
    if (selectedProtocol && !deriveProtocolTags(inc).includes(selectedProtocol)) {
      return false
    }
    return true
  }

  const activelyBlocked = incidents.filter(
    (inc) =>
      (inc.status === 'auto_quarantined' || inc.status === 'quarantined') &&
      inc.enforced === true,
  )
  const needsReview = incidents.filter((inc) => {
    const isQuarantined =
      inc.status === 'auto_quarantined' || inc.status === 'quarantined'
    return (
      inc.status === 'pending_approval' ||
      (isQuarantined && inc.enforced !== true)
    )
  })
  const resolvedIncidents = incidents
    .filter((inc) => inc.status === 'released' || inc.status === 'dismissed')
    .filter(matchesFilter)
  const activeIncidents = incidents
    .filter((inc) => inc.status !== 'released' && inc.status !== 'dismissed')
    .filter(matchesFilter)

  const visibleActive =
    section === 'blocked' ? activelyBlocked.filter(matchesFilter) : activeIncidents

  const ownerFirewallStub = useMemo(
    () =>
      incidents
        .filter(
          (inc) =>
            (inc.status === 'auto_quarantined' || inc.status === 'quarantined') &&
            inc.enforced === true,
        )
        .map((inc) => ({ ip: inc.source_ip })),
    [incidents],
  )

  // Truthful posture — never hardcode "Safe & Protected" when review is needed
  let postureLabel = 'Protected'
  let postureColor = 'var(--hmg-safe)'
  if (needsReview.length > 0) {
    postureLabel = 'Review needed'
    postureColor = 'var(--hmg-warn)'
  } else if (activelyBlocked.length > 0) {
    postureLabel = `${activelyBlocked.length} threat${activelyBlocked.length === 1 ? '' : 's'} blocked`
    postureColor = 'var(--hmg-safe)'
  } else if (!autoBlockEnabled) {
    postureLabel = 'Manual review mode'
    postureColor = 'var(--hmg-warn)'
  }

  return (
    <main className="flex-1 overflow-y-auto px-4 sm:px-6 py-6">
      <div className="max-w-6xl mx-auto space-y-5">
        {/* Top 3-Metric Status Strip */}
        <section
          aria-label="Clinic protection summary"
          className="border rounded-md grid grid-cols-1 sm:grid-cols-3 divide-y sm:divide-y-0 sm:divide-x overflow-hidden"
          style={{
            backgroundColor: 'var(--hmg-surface)',
            borderColor: 'var(--hmg-border)',
          }}
        >
          <div className="p-4 space-y-1">
            <div
              className="text-[11px] font-medium"
              style={{ color: 'var(--hmg-text-muted)' }}
            >
              Patient &amp; Billing Records
            </div>
            <div
              className="text-sm font-semibold inline-flex items-center gap-1.5"
              style={{ color: postureColor }}
            >
              <span
                className="w-1.5 h-1.5 rounded-full"
                style={{ backgroundColor: postureColor }}
              />
              {postureLabel}
            </div>
          </div>

          <div
            className="p-4 space-y-1"
            style={{ borderColor: 'var(--hmg-border)' }}
          >
            <div
              className="text-[11px] font-medium"
              style={{ color: 'var(--hmg-text-muted)' }}
            >
              Blocked Devices
            </div>
            <div className="text-lg font-semibold leading-tight">
              <SlidingNumber value={activelyBlocked.length} />
            </div>
          </div>

          <div
            className="p-4 flex items-center justify-between gap-3"
            style={{ borderColor: 'var(--hmg-border)' }}
          >
            <div className="space-y-1">
              <div
                className="text-[11px] font-medium"
                style={{ color: 'var(--hmg-text-muted)' }}
              >
                Protection Mode
              </div>
              <div className="text-sm font-semibold">
                Automatic Blocking {autoBlockEnabled ? 'ON' : 'OFF'}
              </div>
            </div>

            <button
              type="button"
              role="switch"
              aria-checked={autoBlockEnabled}
              aria-label="Toggle automatic blocking"
              disabled={togglingAutoBlock}
              onClick={() => onRequestToggleAutoBlock(!autoBlockEnabled)}
              className="relative inline-flex h-6 w-11 shrink-0 items-center rounded-sm border transition-colors disabled:opacity-50"
              style={{
                backgroundColor: autoBlockEnabled
                  ? 'var(--hmg-safe)'
                  : 'var(--hmg-well)',
                borderColor: autoBlockEnabled
                  ? 'var(--hmg-safe)'
                  : 'var(--hmg-border-strong)',
              }}
            >
              <span
                className={`inline-block h-4 w-4 rounded-[2px] transition-transform ${
                  autoBlockEnabled ? 'translate-x-[22px]' : 'translate-x-[2px]'
                }`}
                style={{
                  backgroundColor: autoBlockEnabled
                    ? '#ffffff'
                    : 'var(--hmg-text-muted)',
                }}
              />
            </button>
          </div>
        </section>

        {/* Active Feed Heading */}
        {section === 'overview' && (
          <TopologyView
            devices={devices}
            incidents={incidents}
            firewallRules={ownerFirewallStub}
            mode="owner"
            selectedIp={selectedIp}
            selectedProtocol={selectedProtocol}
            replayState={replayState}
            onReplayStateChange={setReplayState}
            onSelectIp={setSelectedIp}
            onSelectProtocol={setSelectedProtocol}
            onClearFilters={() => {
              setSelectedIp(null)
              setSelectedProtocol(null)
            }}
            onReleaseIp={(ip) => {
              const target =
                incidents.find((inc) => inc.source_ip === ip) || {
                  source_ip: ip,
                  friendly_name: 'Unrecognized Office Device',
                }
              onRequestUnblock(target)
            }}
          />
        )}

        <div className="flex items-center justify-between px-0.5">
          <h1 className="text-sm font-semibold tracking-tight">
            {section === 'blocked' ? 'Blocked Devices' : 'Active Security Updates'}
          </h1>
          <span
            className="font-mono-tech text-xs"
            style={{ color: 'var(--hmg-text-muted)' }}
          >
            {visibleActive.length} {visibleActive.length === 1 ? 'item' : 'items'}
          </span>
        </div>

        {/* Active Incidents or Empty State */}
        {visibleActive.length === 0 ? (
          <section
            className="border rounded-md p-6 flex items-start gap-3"
            style={{
              backgroundColor: 'var(--hmg-surface)',
              borderColor: 'var(--hmg-border)',
            }}
          >
            <ShieldCheck
              className="w-4 h-4 mt-0.5 shrink-0"
              style={{ color: 'var(--hmg-safe)' }}
              strokeWidth={1.75}
            />
            <div className="space-y-1">
              <h2 className="text-sm font-semibold">
                {section === 'blocked'
                  ? 'No devices are currently blocked'
                  : 'No active alerts requiring review'}
              </h2>
              <p
                className="text-xs leading-relaxed"
                style={{ color: 'var(--hmg-text-secondary)' }}
              >
                Minor background checks are automatically filtered out of this
                view.
              </p>
            </div>
          </section>
        ) : (
          <section
            aria-label="Active security updates"
            className="border rounded-md divide-y overflow-hidden"
            style={{
              backgroundColor: 'var(--hmg-surface)',
              borderColor: 'var(--hmg-border)',
            }}
          >
            <AnimatePresence initial={false}>
              {visibleActive.map((incident) => (
                <OwnerIncidentCard
                  key={incident.id}
                  incident={incident}
                  busyAction={busyAction}
                  onBlockDevice={onBlockDevice}
                  onRequestUnblock={onRequestUnblock}
                  onDismissIncident={onDismissIncident}
                  onDownloadBrief={onDownloadBrief}
                  onReplayStateChange={setReplayState}
                />
              ))}
            </AnimatePresence>
          </section>
        )}

        {/* Collapsible Resolved & Dismissed Section */}
        {section === 'overview' && resolvedIncidents.length > 0 && (
          <section
            className="border rounded-md overflow-hidden"
            style={{
              backgroundColor: 'var(--hmg-surface)',
              borderColor: 'var(--hmg-border)',
            }}
          >
            <button
              type="button"
              onClick={() => setResolvedOpen((prev) => !prev)}
              aria-expanded={resolvedOpen}
              className="w-full px-4 h-10 flex items-center justify-between text-xs font-medium"
              style={{
                color: 'var(--hmg-text-secondary)',
                backgroundColor: 'var(--hmg-well)',
              }}
            >
              <span>Resolved &amp; Dismissed ({resolvedIncidents.length})</span>
              {resolvedOpen ? (
                <ChevronDown className="w-4 h-4" />
              ) : (
                <ChevronRight className="w-4 h-4" />
              )}
            </button>

            <AnimatePresence initial={false}>
              {resolvedOpen && (
                <motion.div
                  key="resolved-list"
                  initial={{ opacity: 0 }}
                  animate={{ opacity: 1 }}
                  exit={{ opacity: 0 }}
                  transition={{ duration: 0.11 }}
                  className="divide-y border-t"
                  style={{ borderColor: 'var(--hmg-border)' }}
                >
                  {resolvedIncidents.map((incident) => (
                    <OwnerIncidentCard
                      key={incident.id}
                      incident={incident}
                      busyAction={busyAction}
                      onBlockDevice={onBlockDevice}
                      onRequestUnblock={onRequestUnblock}
                      onDismissIncident={onDismissIncident}
                      onDownloadBrief={onDownloadBrief}
                      onReplayStateChange={setReplayState}
                    />
                  ))}
                </motion.div>
              )}
            </AnimatePresence>
          </section>
        )}
      </div>
    </main>
  )
}
