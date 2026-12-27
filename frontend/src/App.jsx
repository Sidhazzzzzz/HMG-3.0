import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  Activity,
  Download,
  FileCheck2,
  LayoutDashboard,
  LogOut,
  Moon,
  Settings,
  ShieldBan,
  ShieldCheck,
  Sun,
  TerminalSquare,
  ToggleLeft,
} from 'lucide-react'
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
  fetchProtection,
  fetchSettings,
  getStoredSession,
  quarantineIp,
  releaseIp,
  setStoredSession,
  setUnauthorizedHandler,
  updateProtection,
  verifyAuditChain,
} from './api'
import CommandPalette from './components/CommandPalette'
import ConfirmDialog from './components/ConfirmDialog'
import DetectiveView from './components/DetectiveView'
import LoginScreen from './components/LoginScreen'
import OwnerView from './components/OwnerView'
import PrivacyDrawer from './components/PrivacyDrawer'
import Sidebar from './components/Sidebar'
import TopBar from './components/TopBar'

const THEME_KEY = 'hmg_theme'
let themeTransitionTimer = null

function triggerThemeTransition() {
  if (typeof window === 'undefined' || typeof document === 'undefined') return
  const prefersReduced =
    window.matchMedia &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches
  if (prefersReduced) return
  document.documentElement.classList.add('theme-transition')
  if (themeTransitionTimer) {
    clearTimeout(themeTransitionTimer)
  }
  themeTransitionTimer = setTimeout(() => {
    document.documentElement.classList.remove('theme-transition')
    themeTransitionTimer = null
  }, 160)
}

const EMPTY_FIREWALL = {
  table: 'inet hmg_guard',
  set: 'quarantined_ips',
  raw: '',
  elements: [],
  rules: [],
  count: 0,
  available: false,
}

function getInitialTheme(role) {
  try {
    const saved = localStorage.getItem(THEME_KEY)
    if (saved === 'light' || saved === 'dark') return saved
  } catch {
    // Ignore storage errors.
  }
  return role === 'analyst' ? 'dark' : 'light'
}

const SECTION_LABELS = {
  overview: 'Overview',
  blocked: 'Blocked Devices',
  incidents: 'Incidents',
  firewall: 'Kernel nftables',
  audit: 'Audit Ledger',
  settings: 'Settings',
}

export default function App() {
  const [session, setSession] = useState(() => getStoredSession())
  const [theme, setTheme] = useState(() => getInitialTheme(getStoredSession()?.role))
  const [activeView, setActiveView] = useState(() =>
    getStoredSession()?.role === 'analyst' ? 'detective' : 'owner',
  )
  const [ownerSection, setOwnerSection] = useState('overview')
  const [analystSection, setAnalystSection] = useState('overview')
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false)
  const [paletteOpen, setPaletteOpen] = useState(false)
  const [privacyOpen, setPrivacyOpen] = useState(false)
  const [wsStatus, setWsStatus] = useState('reconnecting')

  const [ownerIncidents, setOwnerIncidents] = useState([])
  const [allIncidents, setAllIncidents] = useState([])
  const [devices, setDevices] = useState([])
  const [inspectorOpen, setInspectorOpen] = useState(false)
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
  const [confirmState, setConfirmState] = useState(null)
  const [confirmBusy, setConfirmBusy] = useState(false)
  const [confirmError, setConfirmError] = useState(null)
  const [busyAction, setBusyAction] = useState(null)
  const [errorBanner, setErrorBanner] = useState(null)

  const selectedIncidentIdRef = useRef(selectedIncidentId)
  useEffect(() => {
    selectedIncidentIdRef.current = selectedIncidentId
  }, [selectedIncidentId])

  // Sync CSS data-theme attribute without auto-persisting role default
  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme)
  }, [theme])

  // Global Ctrl+K / Cmd+K shortcut
  useEffect(() => {
    if (!session) return undefined
    function onKeyDown(event) {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault()
        setPaletteOpen((prev) => !prev)
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [session])

  const clearStateAndSignOut = useCallback(() => {
    clearStoredSession()
    setSession(null)
    setActiveView('owner')
    setOwnerSection('overview')
    setAnalystSection('overview')
    setInspectorOpen(false)
    setPaletteOpen(false)
    setPrivacyOpen(false)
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
    const [ownerList, devList, protection] = await Promise.all([
      fetchIncidents('owner'),
      fetchDevices(),
      fetchProtection(),
    ])
    if (role !== 'analyst') {
      return {
        role,
        ownerList,
        fullList: ownerList,
        devList,
        protection,
        settings: null,
        fw: null,
        audit: null,
        verify: null,
        detail: null,
      }
    }

    const [fullList, settings, fw, audit] = await Promise.all([
      fetchIncidents(),
      fetchSettings(),
      fetchFirewallRules().catch(() => EMPTY_FIREWALL),
      fetchAuditLog(),
    ])
    const currentId = selectedIncidentIdRef.current
    const detail =
      currentId && fullList.some((inc) => inc.id === currentId)
        ? await fetchIncidentDetail(currentId)
        : null
    return {
      role,
      ownerList,
      fullList,
      devList,
      protection,
      settings,
      fw,
      audit,
      detail,
    }
  }, [])

  const applySnapshot = useCallback((snap) => {
    setOwnerIncidents(snap.ownerList)
    setAllIncidents(snap.fullList)
    setDevices(snap.devList)
    setAutoBlockEnabled(
      Boolean(
        snap.protection?.auto_block ??
          snap.protection?.auto_block_enabled ??
          snap.settings?.auto_block_enabled ??
          true,
      ),
    )
    if (snap.role === 'analyst') {
      setAlertsConfigured(
        snap.settings?.alerts_configured || { webhook: false, telegram: false },
      )
      setFirewallState(snap.fw || EMPTY_FIREWALL)
      setAuditEntries(snap.audit || [])
      if (snap.detail) {
        setSelectedIncidentDetail(snap.detail)
      }
    }
    setErrorBanner(null)
  }, [])

  const refreshAll = useCallback(async () => {
    if (!session?.role) return
    try {
      const snap = await loadSnapshot(session.role)
      applySnapshot(snap)
    } catch (err) {
      setErrorBanner(err.message)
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
  }, [session])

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
  }, [session])

  useEffect(() => {
    if (!session?.token || !session?.role) return
    let cancelled = false
    fetchMe()
      .then(() => loadSnapshot(session.role))
      .then((snap) => {
        if (!cancelled) {
          applySnapshot(snap)
          if (session.role === 'analyst') {
            verifyAuditChain()
              .then((verify) => {
                if (!cancelled) setAuditVerifyResult(verify)
              })
              .catch(() => {})
          }
        }
      })
      .catch((err) => {
        if (!cancelled) setErrorBanner(err.message)
      })
    return () => {
      cancelled = true
    }
  }, [session, loadSnapshot, applySnapshot])

  useEffect(() => {
    if (!session?.token) return undefined
    let refreshTimer = null
    let maxWaitTimer = null
    const flushRefresh = () => {
      if (refreshTimer !== null) {
        window.clearTimeout(refreshTimer)
        refreshTimer = null
      }
      if (maxWaitTimer !== null) {
        window.clearTimeout(maxWaitTimer)
        maxWaitTimer = null
      }
      refreshAll()
    }
    const scheduleRefresh = () => {
      if (refreshTimer !== null) {
        window.clearTimeout(refreshTimer)
      }
      refreshTimer = window.setTimeout(flushRefresh, 300)
      if (maxWaitTimer === null) {
        maxWaitTimer = window.setTimeout(flushRefresh, 1500)
      }
    }
    const disconnect = connectGatewayWebSocket({
      token: session.token,
      onStatusChange: setWsStatus,
      onAuthFailed: clearStateAndSignOut,
      onMessage: (msg) => {
        if (!msg || !msg.type) return
        if (msg.type === 'settings_updated' && msg.data) {
          const nextAuto = Boolean(
            msg.data.auto_block ?? msg.data.auto_block_enabled,
          )
          setAutoBlockEnabled(nextAuto)
          if (session.role === 'analyst') {
            refreshAudit()
          }
          return
        }
        if (
          msg.type === 'event_received' ||
          msg.type === 'incident_updated' ||
          msg.type === 'quarantine_changed'
        ) {
          scheduleRefresh()
        }
      },
    })
    return () => {
      if (refreshTimer !== null) {
        window.clearTimeout(refreshTimer)
      }
      if (maxWaitTimer !== null) {
        window.clearTimeout(maxWaitTimer)
      }
      disconnect()
    }
  }, [session, clearStateAndSignOut, refreshAll, refreshAudit])

  function handleAuthenticated(nextSession) {
    setStoredSession(nextSession)
    setSession(nextSession)
    setActiveView(nextSession.role === 'analyst' ? 'detective' : 'owner')
    try {
      if (!localStorage.getItem(THEME_KEY)) {
        setTheme(nextSession.role === 'analyst' ? 'dark' : 'light')
      }
    } catch {
      setTheme(nextSession.role === 'analyst' ? 'dark' : 'light')
    }
    setErrorBanner(null)
  }

  const handleToggleTheme = useCallback(() => {
    triggerThemeTransition()
    setTheme((prev) => {
      const next = prev === 'dark' ? 'light' : 'dark'
      try {
        localStorage.setItem(THEME_KEY, next)
      } catch {
        // Ignore storage errors.
      }
      return next
    })
  }, [])

  const handleOpenInspector = useCallback((incidentId) => {
    setSelectedIncidentId(incidentId)
    setInspectorOpen(true)
    setDetailLoading(true)
    fetchIncidentDetail(incidentId)
      .then((detail) => {
        setSelectedIncidentDetail(detail)
        setDetailLoading(false)
      })
      .catch((err) => {
        setErrorBanner(err.message)
        setDetailLoading(false)
      })
  }, [])

  const handleToggleAutoBlock = useCallback(
    async (nextVal) => {
      if (nextVal === false) {
        setConfirmError(null)
        setConfirmState({ type: 'disable-autoblock' })
        return
      }
      setTogglingAutoBlock(true)
      try {
        const res = await updateProtection(true)
        setAutoBlockEnabled(Boolean(res.auto_block ?? res.auto_block_enabled))
        if (session?.role === 'analyst') await refreshAudit()
      } catch (err) {
        setErrorBanner(err.message)
      } finally {
        setTogglingAutoBlock(false)
      }
    },
    [session, refreshAudit],
  )

  const handleRequestUnblock = useCallback((incident) => {
    setConfirmError(null)
    setConfirmState({ type: 'unblock-device', incident })
  }, [])

  const handleConfirmAction = useCallback(
    async (pinValue) => {
      if (!confirmState) return
      setConfirmBusy(true)
      setConfirmError(null)
      try {
        if (confirmState.type === 'disable-autoblock') {
          const res = await updateProtection(
            false,
            session?.role === 'owner' ? pinValue : null,
          )
          setAutoBlockEnabled(Boolean(res.auto_block ?? res.auto_block_enabled))
          if (session?.role === 'analyst') await refreshAudit()
        } else if (confirmState.type === 'unblock-device') {
          await releaseIp(confirmState.incident.source_ip)
          await refreshAll()
        }
        setConfirmState(null)
      } catch (err) {
        setConfirmError(err.message || 'Action failed')
      } finally {
        setConfirmBusy(false)
      }
    },
    [confirmState, session, refreshAudit, refreshAll],
  )

  const handleBlockDevice = useCallback(
    async (ip) => {
      setBusyAction(`block:${ip}`)
      try {
        await quarantineIp(ip)
        await refreshAll()
      } catch (err) {
        setErrorBanner(err.message)
      } finally {
        setBusyAction(null)
      }
    },
    [refreshAll],
  )

  const handleReleaseDevice = useCallback(
    async (ip) => {
      setBusyAction(`release:${ip}`)
      try {
        await releaseIp(ip)
        await refreshAll()
      } catch (err) {
        setErrorBanner(err.message)
      } finally {
        setBusyAction(null)
      }
    },
    [refreshAll],
  )

  const handleDismissIncident = useCallback(
    async (incidentId) => {
      setBusyAction(`dismiss:${incidentId}`)
      try {
        await dismissIncident(incidentId)
        await refreshAll()
      } catch (err) {
        setErrorBanner(err.message)
      } finally {
        setBusyAction(null)
      }
    },
    [refreshAll],
  )

  const handleExportIncident = useCallback(
    async (incidentId, format) => {
      setBusyAction(`export:${incidentId}:${format}`)
      try {
        await downloadIncidentExport(incidentId, format)
        if (session?.role === 'analyst') {
          await refreshAudit()
        }
      } catch (err) {
        setErrorBanner(err.message)
      } finally {
        setBusyAction(null)
      }
    },
    [session, refreshAudit],
  )

  const handleVerifyAudit = useCallback(async () => {
    setVerifyingAudit(true)
    try {
      const verify = await verifyAuditChain()
      setAuditVerifyResult(verify)
    } catch (err) {
      setErrorBanner(err.message)
    } finally {
      setVerifyingAudit(false)
    }
  }, [])

  const commands = useMemo(() => {
    const isAnalyst = session?.role === 'analyst'
    const themeCmd = {
      id: 'toggle-theme',
      label: `Switch to ${theme === 'dark' ? 'Light' : 'Dark'} Mode`,
      group: 'Preferences',
      icon: theme === 'dark' ? Sun : Moon,
      keywords: 'theme dark light',
      action: handleToggleTheme,
    }
    const privacyCmd = {
      id: 'privacy',
      label: 'Open Privacy Notice',
      group: 'Compliance',
      icon: ShieldCheck,
      keywords: 'privacy cookies terms local',
      action: () => setPrivacyOpen(true),
    }
    const signOutCmd = {
      id: 'signout',
      label: 'Sign Out',
      group: 'Account',
      icon: LogOut,
      action: clearStateAndSignOut,
    }

    if (!isAnalyst) {
      const list = [
        {
          id: 'owner-overview',
          label: 'Jump to Overview',
          group: 'Navigation',
          icon: LayoutDashboard,
          action: () => setOwnerSection('overview'),
        },
        {
          id: 'owner-blocked',
          label: 'View Blocked Devices',
          group: 'Navigation',
          icon: ShieldBan,
          action: () => setOwnerSection('blocked'),
        },
        themeCmd,
      ]
      if (ownerIncidents[0]) {
        list.push({
          id: 'owner-latest-report',
          label: 'Download Latest Simple Report',
          group: 'Reports',
          icon: Download,
          action: () => handleExportIncident(ownerIncidents[0].id, 'brief'),
        })
      }
      list.push(privacyCmd, signOutCmd)
      return list
    }

    const list = [
      {
        id: 'go-overview',
        label: 'Overview',
        group: 'Navigation',
        icon: LayoutDashboard,
        action: () => {
          setActiveView('detective')
          setAnalystSection('overview')
        },
      },
      {
        id: 'go-incidents',
        label: 'Incidents',
        group: 'Navigation',
        icon: Activity,
        action: () => {
          setActiveView('detective')
          setAnalystSection('incidents')
        },
      },
      {
        id: 'go-firewall',
        label: 'Kernel nftables',
        group: 'Navigation',
        icon: TerminalSquare,
        action: () => {
          setActiveView('detective')
          setAnalystSection('firewall')
        },
      },
      {
        id: 'go-audit',
        label: 'Audit Ledger',
        group: 'Navigation',
        icon: FileCheck2,
        action: () => {
          setActiveView('detective')
          setAnalystSection('audit')
        },
      },
      {
        id: 'go-settings',
        label: 'Settings',
        group: 'Navigation',
        icon: Settings,
        action: () => {
          setActiveView('detective')
          setAnalystSection('settings')
        },
      },
      {
        id: 'verify-audit',
        label: 'Verify Audit Hash Chain',
        group: 'Actions',
        icon: FileCheck2,
        action: () => {
          setActiveView('detective')
          setAnalystSection('audit')
          handleVerifyAudit()
        },
      },
      {
        id: 'toggle-autoblock',
        label: `${autoBlockEnabled ? 'Disable' : 'Enable'} Auto-Block`,
        group: 'Actions',
        icon: ToggleLeft,
        action: () => handleToggleAutoBlock(!autoBlockEnabled),
      },
      themeCmd,
    ]
    if (allIncidents[0]) {
      list.push({
        id: 'export-stix',
        label: 'Export Latest STIX 2.1',
        group: 'Exports',
        icon: Download,
        action: () => handleExportIncident(allIncidents[0].id, 'stix'),
      })
    }
    list.push(privacyCmd, signOutCmd)
    return list
  }, [
    session,
    theme,
    ownerIncidents,
    allIncidents,
    autoBlockEnabled,
    handleToggleTheme,
    clearStateAndSignOut,
    handleExportIncident,
    handleVerifyAudit,
    handleToggleAutoBlock,
  ])

  if (!session) {
    return (
      <MotionConfig reducedMotion="user">
        <LoginScreen onAuthenticated={handleAuthenticated} />
      </MotionConfig>
    )
  }

  const effectiveView = session.role === 'analyst' ? activeView : 'owner'
  const currentSection = effectiveView === 'owner' ? ownerSection : analystSection
  const blockedCount = ownerIncidents.filter(
    (i) =>
      (i.status === 'auto_quarantined' || i.status === 'quarantined') &&
      i.enforced === true,
  ).length

  return (
    <MotionConfig reducedMotion="user">
      <div
        className="h-screen w-screen overflow-hidden flex font-sans-ui"
        style={{
          backgroundColor: 'var(--hmg-canvas)',
          color: 'var(--hmg-text-primary)',
        }}
      >
        {/* Persistent Collapsible Sidebar */}
        <Sidebar
          role={session.role}
          activeView={effectiveView}
          section={currentSection}
          collapsed={sidebarCollapsed}
          blockedCount={blockedCount}
          incidentCount={allIncidents.length}
          onSelectSection={(sec) => {
            if (effectiveView === 'owner') setOwnerSection(sec)
            else setAnalystSection(sec)
          }}
        />

        {/* Right Shell */}
        <div className="flex-1 min-w-0 flex flex-col h-full">
          <TopBar
            session={session}
            activeView={effectiveView}
            breadcrumb={SECTION_LABELS[currentSection] || 'Overview'}
            theme={theme}
            wsStatus={wsStatus}
            sidebarCollapsed={sidebarCollapsed}
            onToggleSidebar={() => setSidebarCollapsed((c) => !c)}
            onToggleTheme={handleToggleTheme}
            onOpenPalette={() => setPaletteOpen(true)}
            onViewChange={(view) => {
              setActiveView(view)
              if (view === 'owner') setOwnerSection('overview')
              else setAnalystSection('overview')
            }}
            onSignOut={clearStateAndSignOut}
          />

          <AnimatePresence initial={false}>
            {errorBanner && (
              <motion.div
                key="error-banner"
                initial={{ opacity: 0, y: -4 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -4 }}
                transition={{ duration: 0.16, ease: 'easeOut' }}
                role="alert"
                className="px-4 py-2 border-b flex items-center justify-between gap-3 text-xs"
                style={{
                  backgroundColor: 'var(--hmg-surface)',
                  borderColor: 'var(--hmg-danger)',
                  color: 'var(--hmg-danger)',
                }}
              >
                <span className="font-mono-tech">{errorBanner}</span>
                <button
                  type="button"
                  onClick={() => setErrorBanner(null)}
                  className="underline text-[11px]"
                  style={{ color: 'var(--hmg-text-primary)' }}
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
              section={ownerSection}
              autoBlockEnabled={autoBlockEnabled}
              togglingAutoBlock={togglingAutoBlock}
              busyAction={busyAction}
              onRequestToggleAutoBlock={handleToggleAutoBlock}
              onBlockDevice={handleBlockDevice}
              onRequestUnblock={handleRequestUnblock}
              onDismissIncident={handleDismissIncident}
              onDownloadBrief={(id) => handleExportIncident(id, 'brief')}
            />
          ) : (
            <DetectiveView
              section={analystSection}
              incidents={allIncidents}
              devices={devices}
              selectedIncidentDetail={selectedIncidentDetail}
              inspectorOpen={inspectorOpen}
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
              onOpenInspector={handleOpenInspector}
              onCloseInspector={() => setInspectorOpen(false)}
              onToggleAutoBlock={handleToggleAutoBlock}
              onBlockDevice={handleBlockDevice}
              onReleaseDevice={handleReleaseDevice}
              onDismissIncident={handleDismissIncident}
              onExportIncident={handleExportIncident}
              onRefreshFirewall={refreshFirewall}
              onVerifyAudit={handleVerifyAudit}
            />
          )}

          {/* Compliance Footer */}
          <footer
            className="h-8 px-4 border-t shrink-0 flex items-center justify-between gap-3 text-[11px] font-mono-tech"
            style={{
              backgroundColor: 'var(--hmg-surface)',
              borderColor: 'var(--hmg-border)',
              color: 'var(--hmg-text-muted)',
            }}
          >
            <span className="truncate">
              Local-only · No trackers
            </span>
            <button
              type="button"
              onClick={() => setPrivacyOpen(true)}
              className="underline underline-offset-2 shrink-0 hover:opacity-80"
              style={{ color: 'var(--hmg-text-secondary)' }}
            >
              Privacy &amp; Compliance
            </button>
          </footer>
        </div>

        <CommandPalette
          open={paletteOpen}
          onClose={() => setPaletteOpen(false)}
          commands={commands}
        />
        <PrivacyDrawer
          open={privacyOpen}
          onClose={() => setPrivacyOpen(false)}
        />
        <ConfirmDialog
          open={Boolean(confirmState)}
          title={
            confirmState?.type === 'disable-autoblock'
              ? 'Turn off Automatic Blocking?'
              : 'Unblock this device?'
          }
          description={
            confirmState?.type === 'disable-autoblock'
              ? 'High-risk threats will pause for manual review instead of being stopped automatically.'
              : `Restore network access for ${confirmState?.incident?.friendly_name || confirmState?.incident?.source_ip || 'this device'} to the Clinic Billing Server.`
          }
          note={
            confirmState?.type === 'disable-autoblock'
              ? 'Note: Turning Automatic Blocking back ON later will not automatically block threats that are already pending review.'
              : null
          }
          confirmLabel={
            confirmState?.type === 'disable-autoblock'
              ? 'Turn Off Automatic Blocking'
              : 'Unblock Device'
          }
          requirePin={
            confirmState?.type === 'disable-autoblock' &&
            session?.role === 'owner'
          }
          busy={confirmBusy}
          error={confirmError}
          onClearError={() => setConfirmError(null)}
          onCancel={() => {
            setConfirmState(null)
            setConfirmError(null)
          }}
          onConfirm={handleConfirmAction}
        />
      </div>
    </MotionConfig>
  )
}
