import {
  deriveProtocolTags,
  formatUtcTime,
  getStatusMeta,
} from '../api'
import AuditPanel from './AuditPanel'
import FirewallPanel from './FirewallPanel'
import SessionReplay from './SessionReplay'

function getRiskAccent(score) {
  if (score >= 70) {
    return {
      text: 'text-[#ef4444]',
      bar: 'bg-[#ef4444]',
      badge:
        'text-[#ef4444] bg-[rgba(239,68,68,0.10)] border border-[rgba(239,68,68,0.28)]',
    }
  }
  if (score >= 40) {
    return {
      text: 'text-[#f59e0b]',
      bar: 'bg-[#f59e0b]',
      badge:
        'text-[#f59e0b] bg-[rgba(245,158,11,0.10)] border border-[rgba(245,158,11,0.28)]',
    }
  }
  return {
    text: 'text-[#22c55e]',
    bar: 'bg-[#22c55e]',
    badge:
      'text-[#22c55e] bg-[rgba(34,197,94,0.10)] border border-[rgba(34,197,94,0.28)]',
  }
}

const IOC_FIELDS = [
  { key: 'ips', label: 'IP Addresses' },
  { key: 'paths', label: 'HTTP Paths' },
  { key: 'urls', label: 'URLs' },
  { key: 'usernames', label: 'Usernames' },
  { key: 'commands', label: 'Commands' },
  { key: 'shares', label: 'SMB Shares' },
  { key: 'user_agents', label: 'User-Agents' },
]

export default function DetectiveView({
  incidents = [],
  devices = [],
  selectedIncidentId,
  selectedIncidentDetail,
  detailLoading,
  firewallRules = [],
  firewallLoading,
  auditEntries = [],
  auditVerifyResult,
  verifyingAudit,
  busyAction,
  onSelectIncident,
  onBlockDevice,
  onReleaseDevice,
  onDismissIncident,
  onRefreshFirewall,
  onVerifyAudit,
}) {
  const activeIncident =
    selectedIncidentDetail &&
    selectedIncidentDetail.id === selectedIncidentId
      ? selectedIncidentDetail
      : incidents.find((inc) => inc.id === selectedIncidentId) || null

  const activeMeta = activeIncident ? getStatusMeta(activeIncident.status) : null
  const activeRisk = activeIncident
    ? getRiskAccent(activeIncident.risk_score ?? 0)
    : null

  return (
    <main className="flex-1 flex flex-col lg:flex-row min-h-0 overflow-hidden">
      {/* Left Sidebar (320px fixed width on desktop) */}
      <aside className="w-full lg:w-80 shrink-0 bg-[#101217] border-b lg:border-b-0 lg:border-r border-[#222631] flex flex-col min-h-0 max-h-80 lg:max-h-none">
        {/* Incidents List */}
        <div className="flex-1 min-h-0 flex flex-col border-b border-[#222631]">
          <div className="px-4 py-2.5 border-b border-[#222631] flex items-center justify-between">
            <h2 className="text-xs font-medium uppercase tracking-wider text-[#8b93a7]">
              Incidents
            </h2>
            <span className="font-mono-tech text-xs text-[#565e70]">
              {incidents.length}
            </span>
          </div>

          <div className="flex-1 overflow-y-auto divide-y divide-[#222631]">
            {incidents.length === 0 ? (
              <div className="p-4 text-xs text-[#565e70]">
                Waiting for correlated honeypot incidents...
              </div>
            ) : (
              incidents.map((inc) => {
                const selected = inc.id === selectedIncidentId
                const meta = getStatusMeta(inc.status)
                const risk = getRiskAccent(inc.risk_score ?? 0)
                const protocols = deriveProtocolTags(inc)

                return (
                  <button
                    key={inc.id}
                    type="button"
                    onClick={() => onSelectIncident(inc.id)}
                    className={`w-full text-left px-4 py-3 transition-colors space-y-1.5 ${
                      selected
                        ? 'bg-[#171a21] border-l-2 border-l-[#edf0f5]'
                        : 'hover:bg-[#171a21] border-l-2 border-l-transparent'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className={`w-2 h-2 rounded-full shrink-0 ${meta.dotClass}`} />
                        <span className="font-mono-tech text-xs font-medium text-[#edf0f5] truncate">
                          {inc.source_ip}
                        </span>
                      </div>
                      <span
                        className={`font-mono-tech text-[11px] font-medium px-1.5 py-0.5 rounded ${risk.badge}`}
                      >
                        {inc.risk_score ?? 0}
                      </span>
                    </div>

                    <div className="flex items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-1">
                        {protocols.map((proto) => (
                          <span
                            key={proto}
                            className="font-mono-tech text-[10px] text-[#8b93a7] bg-[#090a0d] border border-[#222631] rounded px-1.5 py-0.5"
                          >
                            {proto}
                          </span>
                        ))}
                      </div>
                      <span className="font-mono-tech text-[10px] text-[#565e70]">
                        #{inc.id}
                      </span>
                    </div>
                  </button>
                )
              })
            )}
          </div>
        </div>

        {/* Discovered Devices Table */}
        <div className="h-56 shrink-0 flex flex-col">
          <div className="px-4 py-2.5 border-b border-[#222631] flex items-center justify-between">
            <h2 className="text-xs font-medium uppercase tracking-wider text-[#8b93a7]">
              Discovered Devices
            </h2>
            <span className="font-mono-tech text-xs text-[#565e70]">
              {devices.length}
            </span>
          </div>

          <div className="flex-1 overflow-y-auto divide-y divide-[#222631]">
            {devices.length === 0 ? (
              <div className="p-4 text-xs text-[#565e70]">
                No LAN devices observed yet.
              </div>
            ) : (
              devices.map((dev) => {
                const isQuarantined =
                  dev.status === 'quarantined' ||
                  dev.quarantine_status === 'auto_quarantined' ||
                  dev.quarantine_status === 'quarantined'
                return (
                  <div
                    key={dev.id}
                    className="px-4 py-2 flex items-center justify-between gap-2 text-xs"
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      <span
                        className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                          isQuarantined ? 'bg-[#ef4444]' : 'bg-[#22c55e]'
                        }`}
                      />
                      <span className="font-mono-tech text-[#edf0f5] truncate">
                        {dev.ip_address}
                      </span>
                    </div>

                    <div className="flex items-center gap-2 shrink-0">
                      <span className="font-mono-tech text-[11px] text-[#8b93a7]">
                        {dev.event_count} ev
                      </span>
                      <span
                        className={`font-mono-tech text-[10px] px-1.5 py-0.5 rounded ${
                          isQuarantined
                            ? 'text-[#ef4444] bg-[rgba(239,68,68,0.10)] border border-[rgba(239,68,68,0.28)]'
                            : 'text-[#22c55e] bg-[rgba(34,197,94,0.10)] border border-[rgba(34,197,94,0.28)]'
                        }`}
                      >
                        {isQuarantined ? 'BLOCKED' : 'ACTIVE'}
                      </span>
                    </div>
                  </div>
                )
              })
            )}
          </div>
        </div>
      </aside>

      {/* Main Workspace (Right Pane) */}
      <section className="flex-1 overflow-y-auto p-4 sm:p-6 space-y-5 min-w-0">
        {activeIncident ? (
          <>
            {/* Dossier Header */}
            <div className="bg-[#101217] border border-[#222631] rounded-lg p-4 sm:p-5 space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <span className="font-mono-tech text-lg font-semibold text-[#edf0f5]">
                      {activeIncident.source_ip}
                    </span>
                    <span
                      className={`font-mono-tech text-[11px] font-medium px-2 py-0.5 rounded ${activeMeta.pillClass}`}
                    >
                      {activeMeta.socLabel}
                    </span>
                    <span className="font-mono-tech text-xs text-[#565e70]">
                      INC-{activeIncident.id}
                    </span>
                  </div>
                  <div className="font-mono-tech text-xs text-[#565e70] flex flex-wrap gap-x-4 gap-y-1">
                    <span>First seen: {formatUtcTime(activeIncident.first_seen)}</span>
                    <span>Last seen: {formatUtcTime(activeIncident.last_seen)}</span>
                    <span>Events: {activeIncident.event_count}</span>
                  </div>
                </div>

                {/* Quick Actions */}
                <div className="flex flex-wrap items-center gap-2">
                  {(activeIncident.status === 'pending_approval' ||
                    activeIncident.status === 'released' ||
                    activeIncident.status === 'dismissed') && (
                    <button
                      type="button"
                      disabled={busyAction === `block:${activeIncident.source_ip}`}
                      onClick={() => onBlockDevice(activeIncident.source_ip)}
                      className="px-3 py-1.5 text-xs font-medium rounded bg-[#edf0f5] text-[#090a0d] hover:bg-white transition-colors disabled:opacity-50"
                    >
                      {busyAction === `block:${activeIncident.source_ip}`
                        ? 'Blocking...'
                        : 'Block Device'}
                    </button>
                  )}

                  {(activeIncident.status === 'auto_quarantined' ||
                    activeIncident.status === 'quarantined') && (
                    <button
                      type="button"
                      disabled={busyAction === `release:${activeIncident.source_ip}`}
                      onClick={() => onReleaseDevice(activeIncident.source_ip)}
                      className="px-3 py-1.5 text-xs font-medium rounded border border-[#222631] bg-[#090a0d] text-[#edf0f5] hover:bg-[#171a21] transition-colors disabled:opacity-50"
                    >
                      {busyAction === `release:${activeIncident.source_ip}`
                        ? 'Releasing...'
                        : 'Unblock / Undo'}
                    </button>
                  )}

                  {activeIncident.status === 'pending_approval' && (
                    <button
                      type="button"
                      disabled={busyAction === `dismiss:${activeIncident.id}`}
                      onClick={() => onDismissIncident(activeIncident.id)}
                      className="px-2.5 py-1.5 text-xs font-medium rounded border border-[#222631] text-[#8b93a7] hover:text-[#edf0f5] hover:bg-[#171a21] transition-colors disabled:opacity-50"
                    >
                      Dismiss
                    </button>
                  )}
                </div>
              </div>

              {/* Risk Score Progress Bar */}
              <div className="space-y-1.5">
                <div className="flex items-center justify-between text-xs">
                  <span className="text-[#8b93a7]">Risk Score</span>
                  <span className={`font-mono-tech font-semibold ${activeRisk.text}`}>
                    {activeIncident.risk_score ?? 0} / 100
                  </span>
                </div>
                <div className="h-1.5 w-full bg-[#090a0d] border border-[#222631] rounded-sm overflow-hidden">
                  <div
                    className={`h-full transition-all ${activeRisk.bar}`}
                    style={{
                      width: `${Math.min(100, Math.max(0, activeIncident.risk_score ?? 0))}%`,
                    }}
                  />
                </div>
              </div>

              <p className="text-sm text-[#edf0f5] leading-relaxed pt-1 border-t border-[#222631]">
                {activeIncident.owner_summary || activeIncident.reason}
              </p>
            </div>

            {/* Explainable Risk Breakdown & MITRE Tags + Extracted IOCs */}
            <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
              {/* Risk Breakdown & MITRE */}
              <section className="bg-[#101217] border border-[#222631] rounded-lg overflow-hidden">
                <div className="px-4 py-2.5 border-b border-[#222631] flex items-center justify-between">
                  <h3 className="text-xs font-medium uppercase tracking-wider text-[#8b93a7]">
                    Explainable Risk &amp; MITRE ATT&amp;CK
                  </h3>
                  <span className="font-mono-tech text-xs text-[#565e70]">
                    {(activeIncident.risk_breakdown || []).length} rules
                  </span>
                </div>

                <div className="p-4 space-y-3">
                  {(activeIncident.risk_breakdown || []).length === 0 ? (
                    <p className="text-xs text-[#565e70]">No scoring rules triggered.</p>
                  ) : (
                    <div className="space-y-2">
                      {activeIncident.risk_breakdown.map((rule) => (
                        <div
                          key={rule.rule_id}
                          className="bg-[#090a0d] border border-[#222631] rounded p-3 flex items-start justify-between gap-3"
                        >
                          <div className="space-y-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="font-mono-tech text-xs text-[#edf0f5]">
                                {rule.rule_id}
                              </span>
                              <span className="font-mono-tech text-[11px] text-[#f59e0b] bg-[rgba(245,158,11,0.10)] border border-[rgba(245,158,11,0.28)] rounded px-1.5 py-0.5">
                                {rule.mitre_id}
                              </span>
                            </div>
                            <p className="text-xs text-[#8b93a7]">{rule.reason}</p>
                            <p className="text-[11px] text-[#565e70]">{rule.mitre_name}</p>
                          </div>
                          <span className="font-mono-tech text-xs font-semibold text-[#ef4444] shrink-0">
                            +{rule.points}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </section>

              {/* Extracted IOCs */}
              <section className="bg-[#101217] border border-[#222631] rounded-lg overflow-hidden">
                <div className="px-4 py-2.5 border-b border-[#222631]">
                  <h3 className="text-xs font-medium uppercase tracking-wider text-[#8b93a7]">
                    Extracted Indicators (IOCs)
                  </h3>
                </div>

                <div className="divide-y divide-[#222631]">
                  {IOC_FIELDS.map(({ key, label }) => {
                    const values = activeIncident.iocs?.[key] || []
                    return (
                      <div
                        key={key}
                        className="px-4 py-2.5 flex items-start justify-between gap-4 text-xs"
                      >
                        <span className="text-[#8b93a7] shrink-0 w-28">{label}</span>
                        <div className="flex flex-wrap justify-end gap-1.5 min-w-0">
                          {values.length === 0 ? (
                            <span className="font-mono-tech text-[#565e70]">—</span>
                          ) : (
                            values.map((val) => (
                              <span
                                key={val}
                                className="font-mono-tech text-[11px] text-[#edf0f5] bg-[#090a0d] border border-[#222631] rounded px-1.5 py-0.5 break-all"
                              >
                                {val}
                              </span>
                            ))
                          )}
                        </div>
                      </div>
                    )
                  })}
                </div>
              </section>
            </div>

            {/* Session Replay */}
            <SessionReplay
              timeline={activeIncident.timeline || []}
              loading={detailLoading}
            />
          </>
        ) : (
          <div className="bg-[#101217] border border-[#222631] rounded-lg p-6 text-sm text-[#8b93a7]">
            Select an incident from the left sidebar to inspect its risk breakdown,
            extracted IOCs, and correlated session replay.
          </div>
        )}

        {/* Live Firewall Rules & Tamper-Evident Audit Log */}
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
          <FirewallPanel
            rules={firewallRules}
            loading={firewallLoading}
            busyAction={busyAction}
            onRefresh={onRefreshFirewall}
            onReleaseIp={onReleaseDevice}
          />
          <AuditPanel
            entries={auditEntries}
            verifyResult={auditVerifyResult}
            verifying={verifyingAudit}
            onVerify={onVerifyAudit}
          />
        </div>
      </section>
    </main>
  )
}
