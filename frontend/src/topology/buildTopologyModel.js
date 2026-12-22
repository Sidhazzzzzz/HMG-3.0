import { deriveProtocolTags } from '../api'

const DECOY_DEFS = [
  {
    id: 'HTTP',
    port: 8088,
    label: 'HTTP :8088',
    ownerLabel: 'Admin Portal Trap',
  },
  {
    id: 'SSH',
    port: 2222,
    label: 'SSH :2222',
    ownerLabel: 'Remote Access Trap',
  },
  {
    id: 'SMB',
    port: 4450,
    label: 'SMB :4450',
    ownerLabel: 'Shared Folder Trap',
  },
  {
    id: 'REDIS',
    port: 6379,
    label: 'Redis :6379',
    ownerLabel: 'Internal Database Trap',
  },
]

const STATUS_PRIORITY = {
  safe: 0,
  ended: 1,
  review: 2,
  blocked: 3,
}

function pickHigherStatus(current, next) {
  return (STATUS_PRIORITY[next] ?? 0) >= (STATUS_PRIORITY[current] ?? 0)
    ? next
    : current
}

function deriveOwnerDeviceName(friendlyName, ip) {
  if (friendlyName && !friendlyName.includes(ip)) {
    return friendlyName
  }
  return 'Unrecognized Office Device'
}

/**
 * Strip a trailing parenthesized IP (e.g. "Unknown Device (10.10.10.10)")
 * so analyst labels never repeat the IP twice or truncate mid-address.
 */
export function formatHostPrimaryTitle(friendlyName, ip) {
  if (!friendlyName) return 'Unknown Device'
  if (!ip) return friendlyName
  const escaped = ip.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  const stripped = friendlyName
    .replace(new RegExp(`\\s*\\(${escaped}\\)\\s*$`), '')
    .trim()
  return stripped || 'Unknown Device'
}

/**
 * Resolve a single honeypot event into a canonical decoy protocol ID.
 */
export function resolveEventProtocol(ev) {
  if (!ev) return null
  const svc = String(ev.honeypot_service || ev.service || '').toLowerCase()
  const type = String(ev.event_type || ev.type || '').toLowerCase()
  if (svc.includes('http') || type.startsWith('http_')) return 'HTTP'
  if (svc.includes('ssh') || type.startsWith('ssh_')) return 'SSH'
  if (svc.includes('smb') || type.startsWith('smb_')) return 'SMB'
  if (svc.includes('redis') || type.startsWith('redis_')) return 'REDIS'
  return null
}

/**
 * Build a standardized replayState object consumed identically by both
 * Topology2D and Topology3D renderers.
 */
export function buildReplayState({
  incident,
  timeline = [],
  eventIndex = 0,
  playing = false,
}) {
  if (!incident) return null
  const stepCount = timeline.length
  const safeIdx =
    stepCount > 0 ? Math.max(0, Math.min(eventIndex, stepCount - 1)) : 0
  const currentEvent = timeline[safeIdx] || null
  const currentProtocol = resolveEventProtocol(currentEvent)
  const isQuarantined =
    incident.status === 'auto_quarantined' || incident.status === 'quarantined'
  const enforced = isQuarantined && incident.enforced !== false
  const isFinalBlocked =
    enforced && stepCount > 0 && safeIdx === stepCount - 1

  return {
    incidentId: incident.id,
    sourceIp: incident.source_ip,
    status: incident.status,
    enforced,
    eventIndex: safeIdx,
    stepCount,
    currentEvent,
    currentProtocol,
    isFinalBlocked,
    playing,
  }
}

/**
 * Transform live backend devices, incidents, and firewallRules into one
 * normalized graph consumed by both Topology2D and Topology3D renderers.
 * Renders every LAN host with zero artificial caps.
 */
export function buildTopologyModel({
  devices = [],
  incidents = [],
  firewallRules = [],
} = {}) {
  const ruleIps = new Set(
    firewallRules.map((r) => r?.ip).filter((ip) => typeof ip === 'string' && ip),
  )

  const enforcedIpSet = new Set(ruleIps)
  for (const inc of incidents) {
    const isQuarantined =
      inc?.status === 'auto_quarantined' || inc?.status === 'quarantined'
    if (isQuarantined && inc?.enforced === true && inc?.source_ip) {
      enforcedIpSet.add(inc.source_ip)
    }
  }

  const hostMap = new Map()

  function ensureHost(ip, friendlyName = null) {
    if (!ip || ip === '10.10.20.50' || ip === '10.10.10.1' || ip === '10.10.20.1') {
      return null
    }
    if (!hostMap.has(ip)) {
      const resolvedName = friendlyName || `Unknown Device (${ip})`
      hostMap.set(ip, {
        ip,
        friendlyName: resolvedName,
        ownerName: deriveOwnerDeviceName(resolvedName, ip),
        status: enforcedIpSet.has(ip) ? 'blocked' : 'safe',
        enforced: enforcedIpSet.has(ip),
        eventCount: 0,
        incidentCount: 0,
        protocolSet: new Set(),
      })
    } else if (friendlyName) {
      const entry = hostMap.get(ip)
      entry.friendlyName = friendlyName
      entry.ownerName = deriveOwnerDeviceName(friendlyName, ip)
    }
    return hostMap.get(ip)
  }

  // Always represent the known clinic workstation even prior to telemetry.
  ensureHost('10.10.10.20', 'Front Desk PC')

  for (const dev of devices) {
    const host = ensureHost(dev?.ip_address, dev?.friendly_name)
    if (!host) continue
    host.eventCount = Number(dev?.event_count ?? host.eventCount)
    if (enforcedIpSet.has(dev.ip_address)) {
      host.status = pickHigherStatus(host.status, 'blocked')
      host.enforced = true
    }
  }

  const decoyHits = {
    HTTP: 0,
    SSH: 0,
    SMB: 0,
    REDIS: 0,
  }

  for (const inc of incidents) {
    const host = ensureHost(inc?.source_ip, inc?.friendly_name)
    if (!host) continue
    host.incidentCount += 1

    const protos = deriveProtocolTags(inc)
    for (const proto of protos) {
      host.protocolSet.add(proto)
      if (proto in decoyHits) {
        decoyHits[proto] += 1
      }
    }

    const isQuarantined =
      inc?.status === 'auto_quarantined' || inc?.status === 'quarantined'
    if (isQuarantined && (inc?.enforced === true || enforcedIpSet.has(inc.source_ip))) {
      host.status = pickHigherStatus(host.status, 'blocked')
      host.enforced = true
    } else if (isQuarantined && inc?.enforced === false) {
      host.status = pickHigherStatus(host.status, 'ended')
    } else if (inc?.status === 'pending_approval') {
      host.status = pickHigherStatus(host.status, 'review')
    }
  }

  for (const ip of enforcedIpSet) {
    const host = ensureHost(ip)
    if (host) {
      host.status = 'blocked'
      host.enforced = true
    }
  }

  const hosts = Array.from(hostMap.values())
    .map((h) => ({
      ip: h.ip,
      friendlyName: h.friendlyName,
      ownerName: h.ownerName,
      status: h.status,
      enforced: h.enforced,
      eventCount: h.eventCount,
      incidentCount: h.incidentCount,
      protocols: Array.from(h.protocolSet),
    }))
    .sort((a, b) => {
      const diff = (STATUS_PRIORITY[b.status] ?? 0) - (STATUS_PRIORITY[a.status] ?? 0)
      if (diff !== 0) return diff
      return a.ip.localeCompare(b.ip)
    })

  const decoys = DECOY_DEFS.map((def) => ({
    ...def,
    hits: decoyHits[def.id] || 0,
  }))

  const enforcedIps = Array.from(enforcedIpSet).sort()

  return {
    hosts,
    decoys,
    barrier: {
      active: enforcedIps.length > 0,
      enforcedIps,
      count: enforcedIps.length,
    },
    gateway: {
      ip: '10.10.10.1',
      name: 'HMG Gateway',
      ownerName: 'HMG Security Shield',
    },
    protectedTarget: {
      ip: '10.10.20.50',
      name: 'Clinic Billing Server',
      ownerName: 'Patient & Billing Records',
    },
  }
}
