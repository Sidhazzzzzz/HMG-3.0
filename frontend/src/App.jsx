import { useCallback, useEffect, useRef, useState } from 'react'
import {
  connectGatewayWebSocket,
  dismissIncident,
  fetchAuditLog,
  fetchDevices,
  fetchFirewallRules,
  fetchIncidentDetail,
  fetchIncidents,
  fetchSettings,
  quarantineIp,
  releaseIp,
  setAutoBlock,
  verifyAuditChain,
} from './api'
import DetectiveView from './components/DetectiveView'
import OwnerView from './components/OwnerView'
import TopBar from './components/TopBar'

export default function App() {
  const [activeView, setActiveView] = useState('owner')
  const [wsStatus, setWsStatus] = useState('reconnecting')

  const [incidents, setIncidents] = useState([])
  const [devices, setDevices] = useState([])
  const [selectedIncidentId, setSelectedIncidentId] = useState(null)
  const [selectedIncidentDetail, setSelectedIncidentDetail] = useState(null)
  const [detailLoading, setDetailLoading] = useState(false)

  const [firewallRules, setFirewallRules] = useState([])
  const [firewallLoading, setFirewallLoading] = useState(false)

  const [auditEntries, setAuditEntries] = useState([])
  const [auditVerifyResult, setAuditVerifyResult] = useState(null)
  const [verifyingAudit, setVerifyingAudit] = useState(false)

  const [autoBlockEnabled, setAutoBlockEnabled] = useState(true)
  const [togglingAutoBlock, setTogglingAutoBlock] = useState(false)
  const [busyAction, setBusyAction] = useState(null)
  const [errorBanner, setErrorBanner] = useState(null)

  const selectedIncidentIdRef = useRef(selectedIncidentId)
  useEffect(() => {
    selectedIncidentIdRef.current = selectedIncidentId
  }, [selectedIncidentId])

  const loadSnapshot = useCallback(async () => {
    const [incList, devList, settings, fw, audit, verify] = await Promise.all([
      fetchIncidents(),
      fetchDevices(),
      fetchSettings(),
      fetchFirewallRules(),
      fetchAuditLog(),
      verifyAuditChain(),
    ])
    const currentId = selectedIncidentIdRef.current
    const nextId =
      currentId && incList.some((inc) => inc.id === currentId)
        ? currentId
        : incList[0]?.id ?? null
    const detail = nextId ? await fetchIncidentDetail(nextId) : null
    return { incList, devList, settings, fw, audit, verify, nextId, detail }
  }, [])

  const applySnapshot = useCallback((snap) => {
    setIncidents(snap.incList)
    setDevices(snap.devList)
    setAutoBlockEnabled(Boolean(snap.settings.auto_block_enabled))
    setFirewallRules(snap.fw.rules || [])
    setAuditEntries(snap.audit)
    setAuditVerifyResult(snap.verify)
    setSelectedIncidentId(snap.nextId)
    setSelectedIncidentDetail(snap.detail)
    setErrorBanner(null)
  }, [])

  const refreshAll = useCallback(async () => {
    try {
      const snap = await loadSnapshot()
      applySnapshot(snap)
    } catch (err) {
      setErrorBanner(`Backend connection error: ${err.message}`)
    }
  }, [loadSnapshot, applySnapshot])

  const refreshFirewall = useCallback(async () => {
    setFirewallLoading(true)
    try {
      const res = await fetchFirewallRules()
      setFirewallRules(res.rules || [])
    } catch (err) {
      setErrorBanner(err.message)
    } finally {
      setFirewallLoading(false)
    }
  }, [])

  const refreshAudit = useCallback(async () => {
    try {
      const [entries, verify] = await Promise.all([
        fetchAuditLog(),
        verifyAuditChain(),
      ])
      setAuditEntries(entries)
      setAuditVerifyResult(verify)
    } catch (err) {
      setErrorBanner(err.message)
    }
  }, [])

  useEffect(() => {
    let cancelled = false
    loadSnapshot()
      .then((snap) => {
        if (!cancelled) applySnapshot(snap)
      })
      .catch((err) => {
        if (!cancelled) setErrorBanner(`Backend connection error: ${err.message}`)
      })
    return () => {
      cancelled = true
    }
  }, [loadSnapshot, applySnapshot])

  useEffect(() => {
    if (!selectedIncidentId) return
    let cancelled = false
    fetchIncidentDetail(selectedIncidentId)
      .then((detail) => {
        if (!cancelled) {
          setSelectedIncidentDetail(detail)
          setDetailLoading(false)
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setErrorBanner(err.message)
          setDetailLoading(false)
        }
      })
    return () => {
      cancelled = true
    }
  }, [selectedIncidentId])

  useEffect(() => {
    const disconnect = connectGatewayWebSocket({
      onStatusChange: setWsStatus,
      onMessage: (msg) => {
        if (!msg || !msg.type) return
        if (msg.type === 'settings_updated' && msg.data) {
          setAutoBlockEnabled(Boolean(msg.data.auto_block_enabled))
          refreshAudit()
          return
        }
        if (
          msg.type === 'event_received' ||
          msg.type === 'incident_updated' ||
          msg.type === 'quarantine_changed'
        ) {
          refreshAll()
        }
      },
    })
    return disconnect
  }, [refreshAll, refreshAudit])

  function handleSelectIncident(incidentId) {
    if (incidentId !== selectedIncidentId) {
      setDetailLoading(true)
    }
    setSelectedIncidentId(incidentId)
  }

  async function handleToggleAutoBlock(nextVal) {
    setTogglingAutoBlock(true)
    setAutoBlockEnabled(nextVal)
    try {
      const res = await setAutoBlock(nextVal)
      setAutoBlockEnabled(Boolean(res.auto_block_enabled))
      await refreshAudit()
      setErrorBanner(null)
    } catch (err) {
      setAutoBlockEnabled(!nextVal)
      setErrorBanner(err.message)
    } finally {
      setTogglingAutoBlock(false)
    }
  }

  async function handleBlockDevice(ip) {
    setBusyAction(`block:${ip}`)
    try {
      await quarantineIp(ip)
      await refreshAll()
    } catch (err) {
      setErrorBanner(err.message)
    } finally {
      setBusyAction(null)
    }
  }

  async function handleReleaseDevice(ip) {
    setBusyAction(`release:${ip}`)
    try {
      await releaseIp(ip)
      await refreshAll()
    } catch (err) {
      setErrorBanner(err.message)
    } finally {
      setBusyAction(null)
    }
  }

  async function handleDismissIncident(incidentId) {
    setBusyAction(`dismiss:${incidentId}`)
    try {
      await dismissIncident(incidentId)
      await refreshAll()
    } catch (err) {
      setErrorBanner(err.message)
    } finally {
      setBusyAction(null)
    }
  }

  async function handleVerifyAudit() {
    setVerifyingAudit(true)
    try {
      const verify = await verifyAuditChain()
      setAuditVerifyResult(verify)
    } catch (err) {
      setErrorBanner(err.message)
    } finally {
      setVerifyingAudit(false)
    }
  }

  function handleInspectIncident(incidentId) {
    handleSelectIncident(incidentId)
    setActiveView('detective')
  }

  return (
    <div className="min-h-screen h-screen bg-[#090a0d] text-[#edf0f5] flex flex-col font-sans-ui">
      <TopBar
        activeView={activeView}
        onViewChange={setActiveView}
        wsStatus={wsStatus}
        autoBlockEnabled={autoBlockEnabled}
        togglingAutoBlock={togglingAutoBlock}
        onToggleAutoBlock={handleToggleAutoBlock}
      />

      {errorBanner && (
        <div className="bg-[rgba(239,68,68,0.10)] border-b border-[rgba(239,68,68,0.28)] px-4 sm:px-6 py-2 flex items-center justify-between gap-3 text-xs text-[#ef4444]">
          <span className="font-mono-tech">{errorBanner}</span>
          <button
            type="button"
            onClick={() => setErrorBanner(null)}
            className="text-[#edf0f5] hover:underline"
          >
            Dismiss
          </button>
        </div>
      )}

      {activeView === 'owner' ? (
        <OwnerView
          incidents={incidents}
          devices={devices}
          autoBlockEnabled={autoBlockEnabled}
          busyAction={busyAction}
          onBlockDevice={handleBlockDevice}
          onReleaseDevice={handleReleaseDevice}
          onDismissIncident={handleDismissIncident}
          onInspectIncident={handleInspectIncident}
        />
      ) : (
        <DetectiveView
          incidents={incidents}
          devices={devices}
          selectedIncidentId={selectedIncidentId}
          selectedIncidentDetail={selectedIncidentDetail}
          detailLoading={detailLoading}
          firewallRules={firewallRules}
          firewallLoading={firewallLoading}
          auditEntries={auditEntries}
          auditVerifyResult={auditVerifyResult}
          verifyingAudit={verifyingAudit}
          busyAction={busyAction}
          onSelectIncident={handleSelectIncident}
          onBlockDevice={handleBlockDevice}
          onReleaseDevice={handleReleaseDevice}
          onDismissIncident={handleDismissIncident}
          onRefreshFirewall={refreshFirewall}
          onVerifyAudit={handleVerifyAudit}
        />
      )}
    </div>
  )
}
