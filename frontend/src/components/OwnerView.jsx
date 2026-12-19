import { ArrowRight, CheckCircle2, ShieldAlert, ShieldCheck } from 'lucide-react'
import { formatRelativeTime, formatUtcTime, getStatusMeta } from '../api'

export default function OwnerView({
  incidents,
  devices,
  autoBlockEnabled,
  busyAction,
  onBlockDevice,
  onReleaseDevice,
  onDismissIncident,
  onInspectIncident,
}) {
  const activeBlocks = incidents.filter(
    (inc) => inc.status === 'auto_quarantined' || inc.status === 'quarantined',
  )
  const pendingApprovals = incidents.filter(
    (inc) => inc.status === 'pending_approval',
  )

  let postureText = 'All Systems Protected'
  let postureClass = 'text-[#22c55e]'
  let postureDot = 'bg-[#22c55e]'
  let PostureIcon = ShieldCheck

  if (pendingApprovals.length > 0) {
    postureText = `Action Required (${pendingApprovals.length})`
    postureClass = 'text-[#f59e0b]'
    postureDot = 'bg-[#f59e0b]'
    PostureIcon = ShieldAlert
  } else if (activeBlocks.length > 0) {
    const noun = activeBlocks.length === 1 ? 'Threat' : 'Threats'
    postureText = `${activeBlocks.length} ${noun} Contained`
    postureClass = 'text-[#ef4444]'
    postureDot = 'bg-[#ef4444]'
    PostureIcon = ShieldAlert
  }

  return (
    <main className="flex-1 overflow-y-auto px-4 sm:px-6 py-6">
      <div className="max-w-4xl mx-auto space-y-5">
        {/* Network Posture Strip */}
        <section
          aria-label="Network Posture"
          className="bg-[#101217] border border-[#222631] rounded-lg px-4 py-3 flex flex-wrap items-center justify-between gap-3"
        >
          <div className="flex items-center gap-2.5">
            <span className={`w-2 h-2 rounded-full ${postureDot}`} />
            <PostureIcon className={`w-4 h-4 ${postureClass}`} strokeWidth={1.75} />
            <span className={`text-sm font-medium ${postureClass}`}>
              {postureText}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-4 text-xs text-[#8b93a7]">
            <div className="flex items-center gap-1.5">
              <span>Monitored LAN Devices</span>
              <span className="font-mono-tech text-[#edf0f5] bg-[#090a0d] border border-[#222631] rounded px-1.5 py-0.5">
                {devices.length}
              </span>
            </div>

            <span className="h-3.5 w-px bg-[#222631]" aria-hidden="true" />

            <div className="flex items-center gap-1.5">
              <span>Protected Target</span>
              <span className="font-mono-tech text-[#edf0f5]">10.10.20.50</span>
            </div>

            <span className="h-3.5 w-px bg-[#222631]" aria-hidden="true" />

            <div className="flex items-center gap-1.5">
              <span>Auto-Block</span>
              <span
                className={`font-mono-tech ${
                  autoBlockEnabled ? 'text-[#22c55e]' : 'text-[#8b93a7]'
                }`}
              >
                {autoBlockEnabled ? 'Active' : 'Manual Approval'}
              </span>
            </div>
          </div>
        </section>

        {/* Incidents Feed Header */}
        <div className="flex items-center justify-between px-0.5">
          <h1 className="text-sm font-medium text-[#edf0f5] tracking-tight">
            Security Activity
          </h1>
          <span className="font-mono-tech text-xs text-[#565e70]">
            {incidents.length} {incidents.length === 1 ? 'incident' : 'incidents'}
          </span>
        </div>

        {/* Thoughtful Empty State */}
        {incidents.length === 0 ? (
          <section className="bg-[#101217] border border-[#222631] rounded-lg p-6">
            <div className="flex items-start gap-3">
              <CheckCircle2
                className="w-4 h-4 text-[#22c55e] mt-0.5 shrink-0"
                strokeWidth={1.75}
              />
              <div className="space-y-3">
                <div>
                  <h2 className="text-[15px] font-medium text-[#edf0f5]">
                    No suspicious activity detected
                  </h2>
                  <p className="text-sm text-[#8b93a7] mt-1 leading-relaxed">
                    Deception listeners are active on the LAN gateway{' '}
                    <span className="font-mono-tech text-[#edf0f5]">10.10.10.1</span>{' '}
                    and guarding your protected server at{' '}
                    <span className="font-mono-tech text-[#edf0f5]">10.10.20.50</span>.
                  </p>
                </div>

                <div className="flex flex-wrap items-center gap-2 pt-1">
                  <span className="font-mono-tech text-xs text-[#8b93a7] bg-[#090a0d] border border-[#222631] rounded px-2 py-1">
                    HTTP :8088
                  </span>
                  <span className="font-mono-tech text-xs text-[#8b93a7] bg-[#090a0d] border border-[#222631] rounded px-2 py-1">
                    SSH :2222
                  </span>
                  <span className="font-mono-tech text-xs text-[#8b93a7] bg-[#090a0d] border border-[#222631] rounded px-2 py-1">
                    SMB :4450
                  </span>
                </div>
              </div>
            </div>
          </section>
        ) : (
          <section
            aria-label="Incidents Feed"
            className="bg-[#101217] border border-[#222631] rounded-lg divide-y divide-[#222631] overflow-hidden"
          >
            {incidents.map((incident) => {
              const meta = getStatusMeta(incident.status)
              const isPending = incident.status === 'pending_approval'
              const isBlocked =
                incident.status === 'auto_quarantined' ||
                incident.status === 'quarantined'
              const actionPending =
                busyAction === `block:${incident.source_ip}` ||
                busyAction === `release:${incident.source_ip}` ||
                busyAction === `dismiss:${incident.id}`

              return (
                <article
                  key={incident.id}
                  className="p-4 sm:p-5 hover:bg-[#171a21] transition-colors space-y-3"
                >
                  {/* Top row */}
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2.5">
                      <span className="font-mono-tech text-sm font-medium text-[#edf0f5]">
                        {incident.source_ip}
                      </span>
                      <span
                        className={`text-xs font-medium px-2 py-0.5 rounded ${meta.pillClass}`}
                      >
                        {meta.ownerLabel}
                      </span>
                    </div>

                    <div
                      className="font-mono-tech text-xs text-[#565e70]"
                      title={formatUtcTime(incident.last_seen)}
                    >
                      {formatRelativeTime(incident.last_seen)} ·{' '}
                      {formatUtcTime(incident.last_seen)}
                    </div>
                  </div>

                  {/* Plain-English Owner Summary */}
                  <p className="text-[15px] leading-relaxed text-[#edf0f5]">
                    {incident.owner_summary || incident.reason}
                  </p>

                  {/* Action Footer */}
                  <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                    <div className="flex items-center gap-2.5">
                      {isPending && (
                        <>
                          <button
                            type="button"
                            disabled={actionPending}
                            onClick={() => onBlockDevice(incident.source_ip)}
                            className="px-3 py-1.5 text-xs font-medium rounded bg-[#edf0f5] text-[#090a0d] hover:bg-white transition-colors disabled:opacity-50"
                          >
                            {busyAction === `block:${incident.source_ip}`
                              ? 'Blocking...'
                              : 'Block Device'}
                          </button>
                          <button
                            type="button"
                            disabled={actionPending}
                            onClick={() => onDismissIncident(incident.id)}
                            className="px-2.5 py-1.5 text-xs font-medium text-[#8b93a7] hover:text-[#edf0f5] transition-colors disabled:opacity-50"
                          >
                            {busyAction === `dismiss:${incident.id}`
                              ? 'Dismissing...'
                              : 'Dismiss'}
                          </button>
                        </>
                      )}

                      {isBlocked && (
                        <button
                          type="button"
                          disabled={actionPending}
                          onClick={() => onReleaseDevice(incident.source_ip)}
                          className="px-3 py-1.5 text-xs font-medium rounded border border-[#222631] bg-[#090a0d] text-[#edf0f5] hover:bg-[#171a21] transition-colors disabled:opacity-50"
                        >
                          {busyAction === `release:${incident.source_ip}`
                            ? 'Releasing...'
                            : 'Unblock / Undo'}
                        </button>
                      )}
                    </div>

                    <button
                      type="button"
                      onClick={() => onInspectIncident(incident.id)}
                      className="inline-flex items-center gap-1.5 text-xs font-medium text-[#8b93a7] hover:text-[#edf0f5] transition-colors ml-auto"
                    >
                      <span>Inspect Attacker</span>
                      <ArrowRight className="w-3.5 h-3.5" strokeWidth={1.75} />
                    </button>
                  </div>
                </article>
              )
            })}
          </section>
        )}
      </div>
    </main>
  )
}
