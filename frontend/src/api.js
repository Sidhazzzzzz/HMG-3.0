export const API_BASE = import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000'
export const WS_URL = import.meta.env.VITE_WS_URL || 'ws://127.0.0.1:8000/ws'

async function request(path, options = {}) {
  const response = await fetch(`${API_BASE}${path}`, {
    headers: {
      'Content-Type': 'application/json',
      ...(options.headers || {}),
    },
    ...options,
  })

  if (!response.ok) {
    let message = `HTTP ${response.status}`
    try {
      const payload = await response.json()
      if (payload && typeof payload.detail === 'string') {
        message = payload.detail
      }
    } catch {
      // Ignore JSON parse error on non-JSON failure responses.
    }
    throw new Error(message)
  }

  return response.json()
}

export function fetchHealth() {
  return request('/api/health')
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

export function fetchIncidents() {
  return request('/api/incidents')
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

export function fetchSettings() {
  return request('/api/settings')
}

export function setAutoBlock(enabled) {
  return request('/api/settings/auto-block', {
    method: 'POST',
    body: JSON.stringify({ auto_block_enabled: enabled }),
  })
}

export function connectGatewayWebSocket({ onMessage, onStatusChange }) {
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

  function open() {
    if (closed) return
    onStatusChange?.('reconnecting')

    try {
      ws = new WebSocket(WS_URL)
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
      // Let onclose handle reconnection.
    }

    ws.onclose = () => {
      cleanupTimers()
      if (!closed) {
        onStatusChange?.('reconnecting')
        scheduleReconnect()
      }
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
    dotClass: 'bg-[#ef4444]',
    pillClass:
      'text-[#ef4444] bg-[rgba(239,68,68,0.10)] border border-[rgba(239,68,68,0.28)]',
  },
  quarantined: {
    ownerLabel: 'Blocked',
    socLabel: 'QUARANTINED',
    tone: 'danger',
    dotClass: 'bg-[#ef4444]',
    pillClass:
      'text-[#ef4444] bg-[rgba(239,68,68,0.10)] border border-[rgba(239,68,68,0.28)]',
  },
  pending_approval: {
    ownerLabel: 'Needs Your Approval',
    socLabel: 'PENDING_APPROVAL',
    tone: 'warn',
    dotClass: 'bg-[#f59e0b]',
    pillClass:
      'text-[#f59e0b] bg-[rgba(245,158,11,0.10)] border border-[rgba(245,158,11,0.28)]',
  },
  released: {
    ownerLabel: 'Released',
    socLabel: 'RELEASED',
    tone: 'safe',
    dotClass: 'bg-[#22c55e]',
    pillClass:
      'text-[#22c55e] bg-[rgba(34,197,94,0.10)] border border-[rgba(34,197,94,0.28)]',
  },
  dismissed: {
    ownerLabel: 'Dismissed',
    socLabel: 'DISMISSED',
    tone: 'muted',
    dotClass: 'bg-[#565e70]',
    pillClass: 'text-[#8b93a7] bg-[#171a21] border border-[#222631]',
  },
}

export function getStatusMeta(status) {
  return (
    STATUS_META[status] || {
      ownerLabel: status || 'Unknown',
      socLabel: String(status || 'UNKNOWN').toUpperCase(),
      tone: 'muted',
      dotClass: 'bg-[#565e70]',
      pillClass: 'text-[#8b93a7] bg-[#171a21] border border-[#222631]',
    }
  )
}

export function deriveProtocolTags(incident) {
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
