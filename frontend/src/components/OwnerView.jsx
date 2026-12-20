import {
  ArrowRight,
  CheckCircle2,
  Download,
  LogOut,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react'
import { AnimatePresence, motion } from 'motion/react'
import { formatRelativeTime, formatUtcTime, getStatusMeta } from '../api'

export default function OwnerView({
  incidents = [],
  devices = [],
  wsStatus,
  isAnalyst,
  busyAction,
  onBlockDevice,
  onReleaseDevice,
  onDismissIncident,
  onDownloadBrief,
  onInspectIncident,
  onSignOut,
}) {
  const activeBlocks = incidents.filter(
    (inc) => inc.status === 'auto_quarantined' || inc.status === 'quarantined',
  )
  const pendingApprovals = incidents.filter(
    (inc) => inc.status === 'pending_approval',
  )

  let postureText = 'Clinic Billing Server Protected'
  let postureClass = 'text-[#22c55e]'
  let postureDot = 'bg-[#22c55e]'
  let PostureIcon = ShieldCheck

  if (pendingApprovals.length > 0) {
    postureText = `Review Needed (${pendingApprovals.length})`
    postureClass = 'text-[#f59e0b]'
    postureDot = 'bg-[#f59e0b]'
    PostureIcon = ShieldAlert
  } else if (activeBlocks.length > 0) {
    const noun = activeBlocks.length === 1 ? 'Device' : 'Devices'
    postureText = `${activeBlocks.length} ${noun} Blocked`
    postureClass = 'text-[#ef4444]'
    postureDot = 'bg-[#ef4444]'
    PostureIcon = ShieldAlert
  }

  return (
    <main className="flex-1 overflow-y-auto px-4 sm:px-6 py-6">
      <div className="max-w-4xl mx-auto space-y-5">
        {/* Protection Status Banner */}
        <section
          aria-label="Protection Status"
          className="bg-[#101217] border border-[#222631] rounded-lg px-4 py-3.5 flex flex-wrap items-center justify-between gap-3"
        >
          <div className="flex items-center gap-2.5">
            <span className={`w-2 h-2 rounded-full ${postureDot}`} />
            <PostureIcon className={`w-4 h-4 ${postureClass}`} strokeWidth={1.75} />
            <div>
              <div className={`text-sm font-medium ${postureClass}`}>
                {postureText}
              </div>
              <div className="text-xs text-[#8b93a7]">
                Guarding Clinic Billing Server (
                <span className="font-mono-tech text-[#edf0f5]">10.10.20.50</span>)
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-4 text-xs text-[#8b93a7]">
            <div className="flex items-center gap-1.5">
              <span>Blocked Devices</span>
              <span className="font-mono-tech text-[#edf0f5] bg-[#090a0d] border border-[#222631] rounded px-1.5 py-0.5">
                {activeBlocks.length}
              </span>
            </div>

            <div className="flex items-center gap-1.5">
              <span>Devices Seen</span>
              <span className="font-mono-tech text-[#edf0f5] bg-[#090a0d] border border-[#222631] rounded px-1.5 py-0.5">
                {devices.length}
              </span>
            </div>

            <span className="inline-flex items-center gap-1.5 font-mono-tech text-[11px] bg-[#090a0d] border border-[#222631] rounded px-2 py-0.5">
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  wsStatus === 'live' ? 'bg-[#22c55e]' : 'bg-[#f59e0b]'
                }`}
              />
              <span
                className={
                  wsStatus === 'live' ? 'text-[#22c55e]' : 'text-[#f59e0b]'
                }
              >
                {wsStatus === 'live' ? 'Live' : 'Reconnecting'}
              </span>
            </span>

            <button
              type="button"
              onClick={onSignOut}
              className="inline-flex items-center gap-1 text-xs text-[#8b93a7] hover:text-[#edf0f5] transition-colors sm:hidden"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span>Sign Out</span>
            </button>
          </div>
        </section>

        {/* Feed Heading */}
        <div className="flex items-center justify-between px-0.5">
          <h1 className="text-sm font-medium text-[#edf0f5] tracking-tight">
            Important Security Events
          </h1>
          <span className="font-mono-tech text-xs text-[#565e70]">
            {incidents.length} {incidents.length === 1 ? 'item' : 'items'}
          </span>
        </div>

        {/* Empty State */}
        {incidents.length === 0 ? (
          <section className="bg-[#101217] border border-[#222631] rounded-lg p-6">
            <div className="flex items-start gap-3">
              <CheckCircle2
                className="w-4 h-4 text-[#22c55e] mt-0.5 shrink-0"
                strokeWidth={1.75}
              />
              <div className="space-y-1.5">
                <h2 className="text-[15px] font-medium text-[#edf0f5]">
                  No action needed right now
                </h2>
                <p className="text-sm text-[#8b93a7] leading-relaxed">
                  Clinic Billing Server is protected. Minor background noise is
                  automatically hidden from this view so you only see events that
                  need attention.
                </p>
              </div>
            </div>
          </section>
        ) : (
          <section
            aria-label="Security Events Feed"
            className="bg-[#101217] border border-[#222631] rounded-lg divide-y divide-[#222631] overflow-hidden"
          >
            <AnimatePresence initial={false}>
              {incidents.map((incident) => {
                const meta = getStatusMeta(incident.status)
                const isPending = incident.status === 'pending_approval'
                const isBlocked =
                  incident.status === 'auto_quarantined' ||
                  incident.status === 'quarantined'
                const actionBusy =
                  busyAction === `block:${incident.source_ip}` ||
                  busyAction === `release:${incident.source_ip}` ||
                  busyAction === `dismiss:${incident.id}`
                const displayName =
                  incident.friendly_name || `Unknown Device (${incident.source_ip})`

                return (
                  <motion.article
                    key={incident.id}
                    layout="position"
                    initial={{ opacity: 0, y: 6 }}
                    animate={{ opacity: 1, y: 0 }}
                    exit={{ opacity: 0, y: -6 }}
                    transition={{ duration: 0.18, ease: 'easeOut' }}
                    className="p-4 sm:p-5 hover:bg-[#171a21] transition-colors space-y-3"
                  >
                    {/* Header Row */}
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2.5">
                        <span className="text-sm font-medium text-[#edf0f5]">
                          {displayName}
                        </span>
                        <AnimatePresence mode="wait" initial={false}>
                          <motion.span
                            key={incident.status}
                            initial={{ opacity: 0, scale: 0.96 }}
                            animate={{ opacity: 1, scale: 1 }}
                            exit={{ opacity: 0, scale: 0.96 }}
                            transition={{ duration: 0.16, ease: 'easeOut' }}
                            className={`text-xs font-medium px-2 py-0.5 rounded ${meta.pillClass}`}
                          >
                            {meta.ownerLabel}
                          </motion.span>
                        </AnimatePresence>
                      </div>

                      <div
                        className="font-mono-tech text-xs text-[#565e70]"
                        title={formatUtcTime(incident.last_seen)}
                      >
                        {formatRelativeTime(incident.last_seen)}
                      </div>
                    </div>

                    {/* Plain-English Summary */}
                    <p className="text-[15px] leading-relaxed text-[#edf0f5]">
                      {incident.owner_summary || incident.reason}
                    </p>

                    {/* Action Footer */}
                    <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                      <div className="flex flex-wrap items-center gap-2">
                        {isPending && (
                          <>
                            <motion.button
                              type="button"
                              whileTap={{ scale: 0.985 }}
                              disabled={actionBusy}
                              onClick={() => onBlockDevice(incident.source_ip)}
                              className="px-3 py-1.5 text-xs font-medium rounded bg-[#edf0f5] text-[#090a0d] hover:bg-white transition-colors disabled:opacity-50"
                            >
                              {busyAction === `block:${incident.source_ip}`
                                ? 'Blocking...'
                                : 'Block Device'}
                            </motion.button>
                            <motion.button
                              type="button"
                              whileTap={{ scale: 0.985 }}
                              disabled={actionBusy}
                              onClick={() => onDismissIncident(incident.id)}
                              className="px-2.5 py-1.5 text-xs font-medium text-[#8b93a7] hover:text-[#edf0f5] transition-colors disabled:opacity-50"
                            >
                              {busyAction === `dismiss:${incident.id}`
                                ? 'Dismissing...'
                                : 'Dismiss'}
                            </motion.button>
                          </>
                        )}

                        {isBlocked && (
                          <motion.button
                            type="button"
                            whileTap={{ scale: 0.985 }}
                            disabled={actionBusy}
                            onClick={() => onReleaseDevice(incident.source_ip)}
                            className="px-3 py-1.5 text-xs font-medium rounded border border-[#222631] bg-[#090a0d] text-[#edf0f5] hover:bg-[#171a21] transition-colors disabled:opacity-50"
                          >
                            {busyAction === `release:${incident.source_ip}`
                              ? 'Unblocking...'
                              : 'Undo / Unblock'}
                          </motion.button>
                        )}

                        <motion.button
                          type="button"
                          whileTap={{ scale: 0.985 }}
                          disabled={busyAction === `export:${incident.id}:brief`}
                          onClick={() => onDownloadBrief(incident.id)}
                          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded border border-[#222631] bg-[#090a0d] text-[#8b93a7] hover:text-[#edf0f5] hover:bg-[#171a21] transition-colors disabled:opacity-50"
                        >
                          <Download className="w-3.5 h-3.5" strokeWidth={1.75} />
                          <span>Download Brief (.html)</span>
                        </motion.button>
                      </div>

                      {isAnalyst && (
                        <button
                          type="button"
                          onClick={() => onInspectIncident(incident.id)}
                          className="inline-flex items-center gap-1.5 text-xs font-medium text-[#8b93a7] hover:text-[#edf0f5] transition-colors ml-auto"
                        >
                          <span>Inspect in Detective View</span>
                          <ArrowRight className="w-3.5 h-3.5" strokeWidth={1.75} />
                        </button>
                      )}
                    </div>
                  </motion.article>
                )
              })}
            </AnimatePresence>
          </section>
        )}
      </div>
    </main>
  )
}
