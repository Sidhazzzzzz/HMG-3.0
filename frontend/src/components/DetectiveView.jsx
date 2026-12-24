import { useMemo, useState } from 'react'
import {
  deriveProtocolTags,
  formatUtcTime,
  getRiskTierMeta,
  getStatusMeta,
} from '../api'
import { buildTopologyModel } from '../topology/buildTopologyModel'
import AuditPanel from './AuditPanel'
import FirewallPanel from './FirewallPanel'
import IncidentInspector from './IncidentInspector'
import SlidingNumber from './SlidingNumber'
import TopologyView from './TopologyView'

function riskBarColor(score) {
  if (score >= 70) return 'var(--hmg-danger)'
  if (score >= 40) return 'var(--hmg-warn)'
  return 'var(--hmg-safe)'
}

function IncidentsTable({ incidents = [], selectedId, onSelect }) {
  return (
    <section
      className="border rounded-md overflow-hidden"
      style={{
        backgroundColor: 'var(--hmg-surface)',
        borderColor: 'var(--hmg-border)',
      }}
    >
      <div
        className="px-4 h-10 border-b flex items-center justify-between"
        style={{ borderColor: 'var(--hmg-border)' }}
      >
        <h3 className="text-xs font-semibold tracking-tight">Incidents</h3>
        <span
          className="font-mono-tech text-[11px]"
          style={{ color: 'var(--hmg-text-muted)' }}
        >
          {incidents.length} total
        </span>
      </div>

      {incidents.length === 0 ? (
        <div
          className="px-4 py-6 text-xs"
          style={{ color: 'var(--hmg-text-muted)' }}
        >
          Waiting for correlated honeypot incidents...
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr
                className="border-b font-mono-tech text-[10px] uppercase tracking-wider h-8"
                style={{
                  backgroundColor: 'var(--hmg-well)',
                  borderColor: 'var(--hmg-border)',
                  color: 'var(--hmg-text-muted)',
                }}
              >
                <th className="px-3 font-medium">ID</th>
                <th className="px-3 font-medium">Source Device</th>
                <th className="px-3 font-medium">Status</th>
                <th className="px-3 font-medium">Risk</th>
                <th className="px-3 font-medium">Protocols</th>
                <th className="px-3 font-medium">MITRE v20.1</th>
                <th className="px-3 font-medium text-right">Last Seen</th>
              </tr>
            </thead>
            <tbody className="divide-y" style={{ borderColor: 'var(--hmg-border)' }}>
              {incidents.map((inc) => {
                const selected = inc.id === selectedId
                const meta = getStatusMeta(inc.status)
                const tier = getRiskTierMeta(inc.risk_tier)
                const protocols = deriveProtocolTags(inc)
                const score = inc.risk_score ?? 0

                return (
                  <tr
                    key={inc.id}
                    onClick={() => onSelect(inc.id)}
                    className="h-[38px] cursor-pointer border-b last:border-b-0 transition-colors"
                    style={{
                      borderColor: 'var(--hmg-border)',
                      backgroundColor: selected
                        ? 'var(--hmg-hover)'
                        : 'transparent',
                    }}
                  >
                    <td
                      className="px-3 font-mono-tech text-[11px]"
                      style={{ color: 'var(--hmg-text-muted)' }}
                    >
                      #{inc.id}
                    </td>
                    <td className="px-3">
                      <span className="font-mono-tech text-xs font-medium">
                        {inc.source_ip}
                      </span>{' '}
                      <span
                        className="text-[11px] hidden xl:inline"
                        style={{ color: 'var(--hmg-text-muted)' }}
                      >
                        {inc.friendly_name}
                      </span>
                    </td>
                    <td className="px-3">
                      <div className="inline-flex items-center gap-1.5 flex-wrap">
                        <span
                          className="inline-flex items-center gap-1.5 font-mono-tech text-[10px]"
                          style={{
                            color:
                              meta.tone === 'danger'
                                ? 'var(--hmg-danger)'
                                : meta.tone === 'warn'
                                  ? 'var(--hmg-warn)'
                                  : meta.tone === 'safe'
                                    ? 'var(--hmg-safe)'
                                    : 'var(--hmg-text-muted)',
                          }}
                        >
                          <span
                            className="w-1.5 h-1.5 rounded-full"
                            style={{
                              backgroundColor:
                                meta.tone === 'danger'
                                  ? 'var(--hmg-danger)'
                                  : meta.tone === 'warn'
                                    ? 'var(--hmg-warn)'
                                    : meta.tone === 'safe'
                                      ? 'var(--hmg-safe)'
                                      : 'var(--hmg-text-muted)',
                            }}
                          />
                          {meta.socLabel}
                        </span>
                        {(inc.status === 'auto_quarantined' ||
                          inc.status === 'quarantined') &&
                          inc.enforced === false && (
                            <span
                              className="font-mono-tech text-[9px] font-medium px-1 py-[1px] rounded border"
                              style={{
                                borderColor: 'var(--hmg-warn)',
                                color: 'var(--hmg-warn)',
                                backgroundColor: 'var(--hmg-well)',
                              }}
                            >
                              ENDED
                            </span>
                          )}
                      </div>
                    </td>
                    <td className="px-3">
                      <div className="flex items-center gap-2">
                        <SlidingNumber
                          value={score}
                          className="text-xs font-semibold w-7"
                        />
                        <div
                          className="w-14 h-1 rounded-sm overflow-hidden hidden sm:block"
                          style={{ backgroundColor: 'var(--hmg-border)' }}
                        >
                          <div
                            className="h-full"
                            style={{
                              width: `${Math.min(100, score)}%`,
                              backgroundColor: riskBarColor(score),
                            }}
                          />
                        </div>
                        <span
                          className="font-mono-tech text-[9px] hidden md:inline"
                          style={{ color: 'var(--hmg-text-muted)' }}
                        >
                          {tier.label}
                        </span>
                      </div>
                    </td>
                    <td className="px-3">
                      <div className="flex flex-wrap gap-1">
                        {protocols.map((p) => (
                          <span
                            key={p}
                            className="font-mono-tech text-[10px] px-1.5 py-0.2 rounded border"
                            style={{
                              borderColor: 'var(--hmg-border)',
                              backgroundColor: 'var(--hmg-well)',
                              color: 'var(--hmg-text-secondary)',
                            }}
                          >
                            {p}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="px-3">
                      <div className="flex flex-wrap gap-1">
                        {(inc.mitre_tags || []).slice(0, 3).map((tag) => (
                          <span
                            key={tag.id}
                            className="font-mono-tech text-[10px] px-1.5 py-0.2 rounded border"
                            style={{
                              borderColor: 'var(--hmg-border)',
                              color: 'var(--hmg-warn)',
                              backgroundColor: 'var(--hmg-well)',
                            }}
                          >
                            {tag.id}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td
                      className="px-3 font-mono-tech text-[11px] text-right whitespace-nowrap"
                      style={{ color: 'var(--hmg-text-muted)' }}
                    >
                      {formatUtcTime(inc.last_seen)}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  )
}

export default function DetectiveView({
  section = 'overview',
  incidents = [],
  devices = [],
  selectedIncidentDetail,
  inspectorOpen,
  detailLoading,
  firewallState,
  firewallLoading,
  auditEntries = [],
  auditVerifyResult,
  verifyingAudit,
  autoBlockEnabled,
  togglingAutoBlock,
  alertsConfigured = { webhook: false, telegram: false },
  busyAction,
  onOpenInspector,
  onCloseInspector,
  onToggleAutoBlock,
  onBlockDevice,
  onReleaseDevice,
  onDismissIncident,
  onExportIncident,
  onRefreshFirewall,
  onVerifyAudit,
}) {
  const [selectedIp, setSelectedIp] = useState(null)
  const [selectedProtocol, setSelectedProtocol] = useState(null)
  const [replayState, setReplayState] = useState(null)

  const firewallRules = useMemo(
    () => firewallState?.elements || firewallState?.rules || [],
    [firewallState],
  )
  const topologyModel = useMemo(
    () => buildTopologyModel({ devices, incidents, firewallRules }),
    [devices, incidents, firewallRules],
  )
  const blockedCount = firewallRules.length
  const highCount = incidents.filter((inc) => inc.risk_tier === 'high').length
  const mediumCount = incidents.filter((inc) => inc.risk_tier === 'medium').length

  const filteredIncidents = incidents.filter((inc) => {
    if (selectedIp && inc.source_ip !== selectedIp) return false
    if (selectedProtocol && !deriveProtocolTags(inc).includes(selectedProtocol)) {
      return false
    }
    return true
  })

  return (
    <main className="flex-1 overflow-y-auto p-4 sm:p-5 space-y-5">
      {section === 'overview' && (
        <>
          {/* Compact 4-Metric Hairline Strip */}
          <section
            className="border rounded-md grid grid-cols-2 lg:grid-cols-4 divide-x divide-y lg:divide-y-0 overflow-hidden"
            style={{
              backgroundColor: 'var(--hmg-surface)',
              borderColor: 'var(--hmg-border)',
            }}
          >
            <div className="p-3.5 space-y-1">
              <div className="text-[11px]" style={{ color: 'var(--hmg-text-muted)' }}>
                High-Risk Incidents
              </div>
              <div className="text-lg font-semibold" style={{ color: 'var(--hmg-danger)' }}>
                <SlidingNumber value={highCount} />
              </div>
            </div>
            <div className="p-3.5 space-y-1" style={{ borderColor: 'var(--hmg-border)' }}>
              <div className="text-[11px]" style={{ color: 'var(--hmg-text-muted)' }}>
                Pending Review
              </div>
              <div className="text-lg font-semibold" style={{ color: 'var(--hmg-warn)' }}>
                <SlidingNumber value={mediumCount} />
              </div>
            </div>
            <div className="p-3.5 space-y-1" style={{ borderColor: 'var(--hmg-border)' }}>
              <div className="text-[11px]" style={{ color: 'var(--hmg-text-muted)' }}>
                Active Kernel Drops
              </div>
              <div className="text-lg font-semibold">
                <SlidingNumber value={blockedCount} />
              </div>
            </div>
            <div className="p-3.5 space-y-1" style={{ borderColor: 'var(--hmg-border)' }}>
              <div className="text-[11px]" style={{ color: 'var(--hmg-text-muted)' }}>
                Discovered Devices
              </div>
              <div className="text-lg font-semibold">
                <SlidingNumber value={topologyModel.hosts.length} />
              </div>
            </div>
          </section>

          <TopologyView
            devices={devices}
            incidents={incidents}
            firewallRules={firewallState?.elements || firewallState?.rules || []}
            mode="analyst"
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
            onReleaseIp={onReleaseDevice}
          />

          <IncidentsTable
            incidents={filteredIncidents}
            selectedId={inspectorOpen ? selectedIncidentDetail?.id : null}
            onSelect={onOpenInspector}
          />
        </>
      )}

      {section === 'incidents' && (
        <IncidentsTable
          incidents={incidents}
          selectedId={inspectorOpen ? selectedIncidentDetail?.id : null}
          onSelect={onOpenInspector}
        />
      )}

      {section === 'firewall' && (
        <FirewallPanel
          firewallState={firewallState}
          loading={firewallLoading}
          busyAction={busyAction}
          onRefresh={onRefreshFirewall}
          onReleaseIp={onReleaseDevice}
        />
      )}

      {section === 'audit' && (
        <AuditPanel
          entries={auditEntries}
          verifyResult={auditVerifyResult}
          verifying={verifyingAudit}
          onVerify={onVerifyAudit}
        />
      )}

      {section === 'settings' && (
        <section
          className="max-w-2xl border rounded-md divide-y overflow-hidden"
          style={{
            backgroundColor: 'var(--hmg-surface)',
            borderColor: 'var(--hmg-border)',
          }}
        >
          <div className="p-4 flex items-center justify-between gap-4">
            <div className="space-y-0.5">
              <h3 className="text-sm font-semibold">Auto-Block High Risk</h3>
              <p className="text-xs" style={{ color: 'var(--hmg-text-secondary)' }}>
                Automatically add devices scoring 70+ to the kernel{' '}
                <code className="font-mono-tech">quarantined_ips</code> set.
              </p>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={autoBlockEnabled}
              aria-label="Toggle Auto-Block High Risk"
              disabled={togglingAutoBlock}
              onClick={() => onToggleAutoBlock(!autoBlockEnabled)}
              className="px-3 py-1.5 rounded border text-xs font-mono-tech font-medium disabled:opacity-50"
              style={{
                borderColor: autoBlockEnabled
                  ? 'var(--hmg-safe)'
                  : 'var(--hmg-border-strong)',
                color: autoBlockEnabled
                  ? 'var(--hmg-safe)'
                  : 'var(--hmg-text-secondary)',
                backgroundColor: 'var(--hmg-well)',
              }}
            >
              {autoBlockEnabled ? 'ENABLED' : 'MANUAL'}
            </button>
          </div>

          <div
            className="p-4 space-y-2 border-t"
            style={{ borderColor: 'var(--hmg-border)' }}
          >
            <h3 className="text-sm font-semibold">Outbound Alert Channels</h3>
            <p className="text-xs" style={{ color: 'var(--hmg-text-secondary)' }}>
              Notification-only status read from server environment variables. Secrets are never exposed to the browser.
            </p>
            <div className="flex flex-wrap gap-2 pt-1 font-mono-tech text-[11px]">
              <span
                className="px-2.5 py-1 rounded border"
                style={{
                  borderColor: alertsConfigured.webhook
                    ? 'var(--hmg-safe)'
                    : 'var(--hmg-border)',
                  color: alertsConfigured.webhook
                    ? 'var(--hmg-safe)'
                    : 'var(--hmg-text-muted)',
                  backgroundColor: 'var(--hmg-well)',
                }}
              >
                Webhook: {alertsConfigured.webhook ? 'CONFIGURED' : 'DISABLED'}
              </span>
              <span
                className="px-2.5 py-1 rounded border"
                style={{
                  borderColor: alertsConfigured.telegram
                    ? 'var(--hmg-safe)'
                    : 'var(--hmg-border)',
                  color: alertsConfigured.telegram
                    ? 'var(--hmg-safe)'
                    : 'var(--hmg-text-muted)',
                  backgroundColor: 'var(--hmg-well)',
                }}
              >
                Telegram: {alertsConfigured.telegram ? 'CONFIGURED' : 'DISABLED'}
              </span>
            </div>
          </div>
        </section>
      )}

      {/* Slide-Over Incident Inspector */}
      <IncidentInspector
        incident={inspectorOpen ? selectedIncidentDetail : null}
        loading={detailLoading}
        busyAction={busyAction}
        onClose={onCloseInspector}
        onBlockDevice={onBlockDevice}
        onReleaseDevice={onReleaseDevice}
        onDismissIncident={onDismissIncident}
        onExportIncident={onExportIncident}
        onReplayStateChange={setReplayState}
      />
    </main>
  )
}
