import { useCallback, useEffect, useRef, useState } from 'react'
import { AnimatePresence, MotionConfig, motion } from 'motion/react'
import {
  clearStoredSession,
  connectGatewayWebSocket,
  dismissIncident,
  downloadIncidentExport,
  fetchAuditLog,
  fetchDevices,
  fetchFirewallRules,
  fetchIncidentDetail,
  fetchIncidents,
  fetchMe,
  fetchSettings,
  getStoredSession,
  quarantineIp,
  releaseIp,
  setAutoBlock,
  setStoredSession,
  setUnauthorizedHandler,
  verifyAuditChain,
} from './api'
import DetectiveView from './components/DetectiveView'
import LoginScreen from './components/LoginScreen'
import OwnerView from './components/OwnerView'
import TopBar from './components/TopBar'

const EMPTY_FIREWALL = {
  table: 'inet hmg_guard',
  set: 'quarantined_ips',
  raw: '',
  elements: [],
  rules: [],
  count: 0,
}

export default function App() {
  const [session, setSession] = useState(() => getStoredSession())
  const [activeView, setActiveView] = useState('owner')
  const [wsStatus, setWsStatus] = useState('reconnecting')

  const [ownerIncidents, setOwnerIncidents] = useState([])
  const [allIncidents, setAllIncidents] = useState([])
  const [devices, setDevices] = useState([])
  const [selectedIncidentId, setSelectedIncidentId] = useState(null)
  const [selectedIncidentDetail, setSelectedIncidentDetail] = useState(null)
  const [detailLoading, setDetailLoading] = useState(false)

  const [firewallState, setFirewallState] = useState(EMPTY_FIREWALL)
  const [firewallLoading, setFirewallLoading] = useState(false)

  const [auditEntries, setAuditEntries] = useState([])
  const [auditVerifyResult, setAuditVerifyResult] = useState(null)
  const [verifyingAudit, setVerifyingAudit] = useState(false)

  const [autoBlockEnabled, setAutoBlockEnabled] = useState(true)
  const [alertsConfigured, setAlertsConfigured] = useState({
    webhook: false,
    telegram: false,
  })
  const [togglingAutoBlock, setTogglingAutoBlock] = useState(false)
  const [busyAction, setBusyAction] = useState(null)
  const [errorBanner, setErrorBanner] = useState(null)

  const selectedIncidentIdRef = useRef(selectedIncidentId)
  useEffect(() => {
    selectedIncidentIdRef.current = selectedIncidentId
  }, [selectedIncidentId])

  const clearStateAndSignOut = useCallback(() => {
    clearStoredSession()
    setSession(null)
    setActiveView('owner')
    setWsStatus('reconnecting')
    setOwnerIncidents([])
    setAllIncidents([])
    setDevices([])
    setSelectedIncidentId(null)
    setSelectedIncidentDetail(null)
    setFirewallState(EMPTY_FIREWALL)
    setAuditEntries([])
    setAuditVerifyResult(null)
    setErrorBanner(null)
  }, [])

  useEffect(() => {
    setUnauthorizedHandler(clearStateAndSignOut)
    return () => setUnauthorizedHandler(null)
  }, [clearStateAndSignOut])

  const loadSnapshot = useCallback(async (role) => {
    const [ownerList, devList] = await Promise.all([
      fetchIncidents('owner'),
      fetchDevices(),
    ])

    if (role !== 'analyst') {
      return {
        role,
        ownerList,
        fullList: ownerList,
        devList,
        settings: null,
        fw: null,
        audit: null,
        verify: null,
        nextId: null,
        detail: null,
      }
    }

    const [fullList, settings, fw, audit, verify] = await Promise.all([
      fetchIncidents(),
      fetchSettings(),
      fetchFirewallRules(),
      fetchAuditLog(),
      verifyAuditChain(),
    ])

    const currentId = selectedIncidentIdRef.current
    const nextId =
      currentId && fullList.some((inc) => inc.id === currentId)
        ? currentId
        : fullList[0]?.id ?? null
    const detail = nextId ? await fetchIncidentDetail(nextId) : null

    return {
      role,
      ownerList,
      fullList,
      devList,
      settings,
      fw,
      audit,
      verify,
      nextId,
      detail,
    }
  }, [])

  const applySnapshot = useCallback((snap) => {
    setOwnerIncidents(snap.ownerList)
    setAllIncidents(snap.fullList)
    setDevices(snap.devList)
    if (snap.role === 'analyst') {
      setAutoBlockEnabled(Boolean(snap.settings?.auto_block_enabled))
      setAlertsConfigured(
        snap.settings?.alerts_configured || { webhook: false, telegram: false },
      )
      setFirewallState(snap.fw || EMPTY_FIREWALL)
      setAuditEntries(snap.audit || [])
      setAuditVerifyResult(snap.verify || null)
      setSelectedIncidentId(snap.nextId)
      setSelectedIncidentDetail(snap.detail)
    }
    setErrorBanner(null)
  }, [])

  const refreshAll = useCallback(async () => {
    if (!session?.role) return
    try {
      const snap = await loadSnapshot(session.role)
      applySnapshot(snap)
    } catch (err) {
      setErrorBanner(`Backend connection error: ${err.message}`)
    }
  }, [session, loadSnapshot, applySnapshot])

  const refreshFirewall = useCallback(async () => {
    if (session?.role !== 'analyst') return
    setFirewallLoading(true)
    try {
      const res = await fetchFirewallRules()
      setFirewallState(res)
    } catch (err) {
      setErrorBanner(err.message)
    } finally {
      setFirewallLoading(false)
    }
  }, [session?.role])

  const refreshAudit = useCallback(async () => {
    if (session?.role !== 'analyst') return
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
  }, [session?.role])

  // Validate stored session and load initial snapshot
  useEffect(() => {
    if (!session?.token || !session?.role) return
    let cancelled = false
    fetchMe()
      .then(() => loadSnapshot(session.role))
      .then((snap) => {
        if (!cancelled) applySnapshot(snap)
      })
      .catch((err) => {
        if (!cancelled) {
          setErrorBanner(`Backend connection error: ${err.message}`)
        }
      })
    return () => {
      cancelled = true
    }
  }, [session?.token, session?.role, loadSnapshot, applySnapshot])

  // Load incident detail when analyst switches selection
  useEffect(() => {
    if (session?.role !== 'analyst' || !selectedIncidentId) return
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
  }, [session?.role, selectedIncidentId])

  // Authenticated WebSocket stream
  useEffect(() => {
    if (!session?.token) return undefined
    const disconnect = connectGatewayWebSocket({
      token: session.token,
      onStatusChange: setWsStatus,
      onAuthFailed: clearStateAndSignOut,
      onMessage: (msg) => {
        if (!msg || !msg.type) return
        if (msg.type === 'settings_updated' && msg.data) {
          if (session.role === 'analyst') {
            setAutoBlockEnabled(Boolean(msg.data.auto_block_enabled))
            refreshAudit()
          }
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
  }, [session?.token, session?.role, clearStateAndSignOut, refreshAll, refreshAudit])

  function handleAuthenticated(nextSession) {
    setStoredSession(nextSession)
    setSession(nextSession)
    setActiveView(nextSession.role === 'analyst' ? 'detective' : 'owner')
    setErrorBanner(null)
  }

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

  async function handleExportIncident(incidentId, format) {
    setBusyAction(`export:${incidentId}:${format}`)
    try {
      await downloadIncidentExport(incidentId, format)
      if (session?.role === 'analyst') {
        await refreshAudit()
      }
      setErrorBanner(null)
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
    if (session?.role !== 'analyst') return
    handleSelectIncident(incidentId)
    setActiveView('detective')
  }

  if (!session) {
    return (
      <MotionConfig reducedMotion="user">
        <LoginScreen onAuthenticated={handleAuthenticated} />
      </MotionConfig>
    )
  }

  const effectiveView = session.role === 'analyst' ? activeView : 'owner'

  return (
    <MotionConfig reducedMotion="user">
      <div className="min-h-screen h-screen bg-[#090a0d] text-[#edf0f5] flex flex-col font-sans-ui">
        <TopBar
          session={session}
          activeView={effectiveView}
          onViewChange={setActiveView}
          wsStatus={wsStatus}
          onSignOut={clearStateAndSignOut}
        />

        <AnimatePresence initial={false}>
          {errorBanner && (
            <motion.div
              key="error-banner"
              initial={{ opacity: 0, y: -6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -6 }}
              transition={{ duration: 0.18, ease: 'easeOut' }}
              role="alert"
              className="bg-[rgba(239,68,68,0.10)] border-b border-[rgba(239,68,68,0.28)] px-4 sm:px-6 py-2 flex items-center justify-between gap-3 text-xs text-[#ef4444]"
            >
              <span className="font-mono-tech">{errorBanner}</span>
              <button
                type="button"
                onClick={() => setErrorBanner(null)}
                className="text-[#edf0f5] hover:underline"
              >
                Dismiss
              </button>
            </motion.div>
          )}
        </AnimatePresence>

      {effectiveView === 'owner' ? (
        <OwnerView
          incidents={ownerIncidents}
          devices={devices}
          wsStatus={wsStatus}
          isAnalyst={session.role === 'analyst'}
          busyAction={busyAction}
          onBlockDevice={handleBlockDevice}
          onReleaseDevice={handleReleaseDevice}
          onDismissIncident={handleDismissIncident}
          onDownloadBrief={(id) => handleExportIncident(id, 'brief')}
          onInspectIncident={handleInspectIncident}
          onSignOut={clearStateAndSignOut}
        />
      ) : (
        <DetectiveView
          incidents={allIncidents}
          devices={devices}
          selectedIncidentId={selectedIncidentId}
          selectedIncidentDetail={selectedIncidentDetail}
          detailLoading={detailLoading}
          firewallState={firewallState}
          firewallLoading={firewallLoading}
          auditEntries={auditEntries}
          auditVerifyResult={auditVerifyResult}
          verifyingAudit={verifyingAudit}
          autoBlockEnabled={autoBlockEnabled}
          togglingAutoBlock={togglingAutoBlock}
          alertsConfigured={alertsConfigured}
          busyAction={busyAction}
          onSelectIncident={handleSelectIncident}
          onToggleAutoBlock={handleToggleAutoBlock}
          onBlockDevice={handleBlockDevice}
          onReleaseDevice={handleReleaseDevice}
          onDismissIncident={handleDismissIncident}
          onExportIncident={handleExportIncident}
          onRefreshFirewall={refreshFirewall}
          onVerifyAudit={handleVerifyAudit}
        />
      )}
      </div>
    </MotionConfig>
  )
}
