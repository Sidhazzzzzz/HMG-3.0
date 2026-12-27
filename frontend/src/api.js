export const API_BASE = import.meta.env.VITE_API_URL || ''
export const WS_URL =
  import.meta.env.VITE_WS_URL ||
  `${window.location.protocol === 'https:' ? 'wss:' : 'ws:'}//${window.location.host}/ws`

const BACKEND_UNREACHABLE_MSG =
  'Unable to reach the HMG Security Shield. Check the gateway appliance or contact IT support.'

function normalizeNetworkError(err) {
  if (
    err instanceof TypeError &&
    /failed to fetch|networkerror|load failed/i.test(err.message || '')
  ) {
    return new Error(BACKEND_UNREACHABLE_MSG)
  }
  return err
}

const SESSION_KEY = 'hmg_auth_session'
let unauthorizedHandler = null

export function setUnauthorizedHandler(handler) {
  unauthorizedHandler = handler
}

export function getStoredSession() {
  try {
    const raw = sessionStorage.getItem(SESSION_KEY)
    if (!raw) return null
    const parsed = JSON.parse(raw)
    if (!parsed || !parsed.token || !parsed.role || !parsed.actor) {
      return null
    }
    return parsed
  } catch {
    return null
  }
}

export function setStoredSession(session) {
  sessionStorage.setItem(SESSION_KEY, JSON.stringify(session))
}

export function clearStoredSession() {
  sessionStorage.removeItem(SESSION_KEY)
}

function getAuthHeader() {
  const session = getStoredSession()
  if (!session?.token) return {}
  return { Authorization: `Bearer ${session.token}` }
}

function handleUnauthorized() {
  clearStoredSession()
  if (typeof unauthorizedHandler === 'function') {
    unauthorizedHandler()
  }
}

async function request(path, options = {}) {
  const {
    skipAuth = false,
    ignoreUnauthorized = false,
    headers = {},
    ...rest
  } = options
  let response
  try {
    response = await fetch(`${API_BASE}${path}`, {
      headers: {
        'Content-Type': 'application/json',
        ...(skipAuth ? {} : getAuthHeader()),
        ...headers,
      },
      ...rest,
    })
  } catch (err) {
    throw normalizeNetworkError(err)
  }

  if (response.status === 401 && !skipAuth && !ignoreUnauthorized) {
    handleUnauthorized()
    throw new Error('Session expired. Please sign in again.')
  }

  if (!response.ok) {
    let message = `HTTP ${response.status}`
    try {
      const payload = await response.json()
      if (payload && typeof payload.detail === 'string') {
        message = payload.detail
      }
    } catch {
      // Ignore JSON parse errors on non-JSON failure responses.
    }
    throw new Error(message)
  }

  return response.json()
}

export function fetchHealth() {
  return request('/api/health', { skipAuth: true })
}

export function loginWithPin(pin) {
  return request('/api/auth/login', {
    method: 'POST',
    skipAuth: true,
    body: JSON.stringify({ pin }),
  })
}

export function loginWithCredentials(username, password) {
  return request('/api/auth/login', {
    method: 'POST',
    skipAuth: true,
    body: JSON.stringify({ username, password }),
  })
}

export function fetchMe() {
  return request('/api/auth/me')
}

export function fetchWsTicket() {
  return request('/api/ws-ticket', { method: 'POST' })
}

export function fetchEvents(sourceIp = null, limit = 100) {
  const params = new URLSearchParams()
  if (sourceIp) params.set('source_ip', sourceIp)
  if (limit) params.set('limit', String(limit))
  const qs = params.toString()
  return request(`/api/events${qs ? `?${qs}` : ''}`)
}

export function fetchDevices() {
  return request('/api/devices')
}

export function fetchIncidents(view = null) {
  const qs = view ? `?view=${encodeURIComponent(view)}` : ''
  return request(`/api/incidents${qs}`)
}

export function fetchIncidentDetail(incidentId) {
  return request(`/api/incidents/${incidentId}`)
}

export function quarantineIp(ip) {
  return request(`/api/quarantine/${encodeURIComponent(ip)}`, {
    method: 'POST',
  })
}

export function releaseIp(ip) {
  return request(`/api/release/${encodeURIComponent(ip)}`, {
    method: 'POST',
  })
}

export function dismissIncident(incidentId) {
  return request(`/api/incidents/${incidentId}/dismiss`, {
    method: 'POST',
  })
}

export function fetchFirewallRules() {
  return request('/api/firewall/rules')
}

export function fetchAuditLog(limit = 200) {
  return request(`/api/audit?limit=${limit}`)
}

export function verifyAuditChain() {
  return request('/api/audit/verify')
}

export function fetchProtection() {
  return request('/api/protection')
}

export function updateProtection(autoBlock, pin = null) {
  const body = { auto_block: autoBlock }
  if (pin !== null && pin !== '') {
    body.pin = pin
  }
  return request('/api/protection', {
    method: 'POST',
    body: JSON.stringify(body),
  })
}

export function fetchSettings() {
  return request('/api/settings')
}

export function setAutoBlock(enabled) {
  return request('/api/settings/auto-block', {
    method: 'POST',
    body: JSON.stringify({ auto_block_enabled: enabled }),
  })
}

export async function downloadIncidentExport(incidentId, format) {
  let response
  try {
    response = await fetch(
      `${API_BASE}/api/incidents/${incidentId}/export?format=${encodeURIComponent(format)}`,
      {
        headers: {
          ...getAuthHeader(),
        },
      },
    )
  } catch (err) {
    throw normalizeNetworkError(err)
  }

  if (response.status === 401) {
    handleUnauthorized()
    throw new Error('Session expired. Please sign in again.')
  }

  if (!response.ok) {
    let message = `Export failed (HTTP ${response.status})`
    try {
      const payload = await response.json()
      if (payload && typeof payload.detail === 'string') {
        message = payload.detail
      }
    } catch {
      // Ignore JSON parse error.
    }
    throw new Error(message)
  }

  const disposition = response.headers.get('content-disposition') || ''
  const match = disposition.match(/filename="([^"]+)"/)
  const extMap = {
    stix: '.stix.json',
    blocklist: '.txt',
    brief: '.html',
  }
  const filename = match
    ? match[1]
    : `hmg-incident-${incidentId}${extMap[format] || '.dat'}`

  const blob = await response.blob()
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  document.body.appendChild(link)
  link.click()
  link.remove()
  URL.revokeObjectURL(url)
  return filename
}

export function connectGatewayWebSocket({
  token,
  onMessage,
  onStatusChange,
  onAuthFailed,
}) {
  let ws = null
  let closed = false
  let retryAttempt = 0
  let reconnectTimer = null
  let pingTimer = null

  function cleanupTimers() {
    if (reconnectTimer) {
      clearTimeout(reconnectTimer)
      reconnectTimer = null
    }
    if (pingTimer) {
      clearInterval(pingTimer)
      pingTimer = null
    }
  }

  async function open() {
    if (closed || !token) return
    onStatusChange?.('reconnecting')

    let ticket
    try {
      const res = await fetchWsTicket()
      ticket = res?.ticket
      if (!ticket) throw new Error('Missing WebSocket ticket')
    } catch {
      if (closed) return
      scheduleReconnect()
      return
    }
    if (closed) return

    const url = `${WS_URL}?ticket=${encodeURIComponent(ticket)}`
    try {
      ws = new WebSocket(url)
    } catch {
      scheduleReconnect()
      return
    }

    ws.onopen = () => {
      retryAttempt = 0
      onStatusChange?.('live')
      pingTimer = setInterval(() => {
        if (ws && ws.readyState === WebSocket.OPEN) {
          ws.send('ping')
        }
      }, 25000)
    }

    ws.onmessage = (event) => {
      try {
        const parsed = JSON.parse(event.data)
        onMessage?.(parsed)
      } catch {
        // Ignore malformed frames.
      }
    }

    ws.onerror = () => {
      // Let onclose handle reconnection / auth failure.
    }

    ws.onclose = (event) => {
      cleanupTimers()
      if (closed) return
      if (event.code === 1008) {
        closed = true
        onAuthFailed?.()
        return
      }
      onStatusChange?.('reconnecting')
      scheduleReconnect()
    }
  }

  function scheduleReconnect() {
    if (closed) return
    const delayMs = Math.min(10000, 1000 * Math.pow(1.5, retryAttempt))
    retryAttempt += 1
    reconnectTimer = setTimeout(open, delayMs)
  }

  open()

  return () => {
    closed = true
    cleanupTimers()
    if (ws) {
      ws.close()
    }
  }
}

export const STATUS_META = {
  auto_quarantined: {
    ownerLabel: 'Auto-Blocked',
    socLabel: 'AUTO_QUARANTINED',
    tone: 'danger',
    dotClass: 'bg-[var(--hmg-danger)]',
    pillClass:
      'text-[var(--hmg-danger)] bg-[var(--hmg-well)] border border-[var(--hmg-danger)]',
  },
  quarantined: {
    ownerLabel: 'Blocked',
    socLabel: 'QUARANTINED',
    tone: 'danger',
    dotClass: 'bg-[var(--hmg-danger)]',
    pillClass:
      'text-[var(--hmg-danger)] bg-[var(--hmg-well)] border border-[var(--hmg-danger)]',
  },
  pending_approval: {
    ownerLabel: 'Needs Approval',
    socLabel: 'PENDING_APPROVAL',
    tone: 'warn',
    dotClass: 'bg-[var(--hmg-warn)]',
    pillClass:
      'text-[var(--hmg-warn)] bg-[var(--hmg-well)] border border-[var(--hmg-warn)]',
  },
  released: {
    ownerLabel: 'Unblocked',
    socLabel: 'RELEASED',
    tone: 'safe',
    dotClass: 'bg-[var(--hmg-safe)]',
    pillClass:
      'text-[var(--hmg-safe)] bg-[var(--hmg-well)] border border-[var(--hmg-safe)]',
  },
  dismissed: {
    ownerLabel: 'Dismissed',
    socLabel: 'DISMISSED',
    tone: 'muted',
    dotClass: 'bg-[var(--hmg-text-muted)]',
    pillClass:
      'text-[var(--hmg-text-secondary)] bg-[var(--hmg-well)] border border-[var(--hmg-border)]',
  },
}

export function getStatusMeta(status) {
  return (
    STATUS_META[status] || {
      ownerLabel: status || 'Unknown',
      socLabel: String(status || 'UNKNOWN').toUpperCase(),
      tone: 'muted',
      dotClass: 'bg-[var(--hmg-text-muted)]',
      pillClass:
        'text-[var(--hmg-text-secondary)] bg-[var(--hmg-well)] border border-[var(--hmg-border)]',
    }
  )
}

export const TIER_META = {
  high: {
    label: 'HIGH',
    pillClass:
      'text-[var(--hmg-danger)] bg-[var(--hmg-well)] border border-[var(--hmg-danger)]',
  },
  medium: {
    label: 'MEDIUM',
    pillClass:
      'text-[var(--hmg-warn)] bg-[var(--hmg-well)] border border-[var(--hmg-warn)]',
  },
  noise: {
    label: 'NOISE',
    pillClass:
      'text-[var(--hmg-text-secondary)] bg-[var(--hmg-well)] border border-[var(--hmg-border)]',
  },
}

export function getRiskTierMeta(tier) {
  return (
    TIER_META[tier] || {
      label: String(tier || 'LOW').toUpperCase(),
      pillClass:
        'text-[var(--hmg-text-secondary)] bg-[var(--hmg-well)] border border-[var(--hmg-border)]',
    }
  )
}

export function deriveProtocolTags(incident) {
  if (Array.isArray(incident?.protocols)) {
    return incident.protocols
  }
  const tags = []
  const ruleIds = new Set((incident?.risk_breakdown || []).map((r) => r.rule_id))
  const iocs = incident?.iocs || {}

  if (
    ruleIds.has('http_sensitive_path') ||
    ruleIds.has('http_multiple_probes') ||
    (iocs.paths && iocs.paths.length > 0) ||
    (iocs.user_agents && iocs.user_agents.length > 0)
  ) {
    tags.push('HTTP')
  }
  if (
    ruleIds.has('ssh_login_attempt') ||
    ruleIds.has('ssh_post_login_recon') ||
    (iocs.commands && iocs.commands.length > 0)
  ) {
    tags.push('SSH')
  }
  if (
    ruleIds.has('smb_share_probe') ||
    (iocs.shares && iocs.shares.length > 0)
  ) {
    tags.push('SMB')
  }
  if (ruleIds.has('redis_probe') || ruleIds.has('redis_destructive_command')) {
    tags.push('REDIS')
  }

  return tags
}

export function formatUtcTime(isoString) {
  if (!isoString) return '—'
  const date = new Date(isoString)
  if (Number.isNaN(date.getTime())) return isoString
  return date.toISOString().replace('T', ' ').slice(0, 19) + ' UTC'
}

export function formatRelativeTime(isoString) {
  if (!isoString) return ''
  const date = new Date(isoString)
  if (Number.isNaN(date.getTime())) return ''
  const diffSec = Math.max(0, Math.floor((Date.now() - date.getTime()) / 1000))
  if (diffSec < 60) return `${diffSec}s ago`
  const diffMin = Math.floor(diffSec / 60)
  if (diffMin < 60) return `${diffMin}m ago`
  const diffHr = Math.floor(diffMin / 60)
  if (diffHr < 24) return `${diffHr}h ago`
  const diffDay = Math.floor(diffHr / 24)
  return `${diffDay}d ago`
}
