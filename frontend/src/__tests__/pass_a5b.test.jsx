import '@testing-library/jest-dom/vitest'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import App from '../App'
import IncidentInspector from '../components/IncidentInspector'
import OwnerView from '../components/OwnerView'

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

const BASE_INCIDENTS = {
  pending: {
    id: 1,
    source_ip: '10.10.10.10',
    friendly_name: 'Unknown Device (10.10.10.10)',
    status: 'pending_approval',
    enforced: false,
    risk_score: 45,
    risk_tier: 'medium',
    risk_breakdown: [{ rule_id: 'http_sensitive_path', points: 25, reason: 'Probe', mitre_id: 'T1190' }],
    mitre_tags: [{ id: 'T1190', name: 'Exploit Public-Facing Application', tactic: 'Initial Access' }],
    owner_summary: 'Unknown Device (10.10.10.10) tried to open restricted clinic portal pages. Please review and choose Block or Dismiss before it can reach Clinic Billing Server.',
    last_seen: '2026-12-22T10:55:00Z',
  },
  expired: {
    id: 2,
    source_ip: '10.10.10.11',
    friendly_name: 'Unknown Device (10.10.10.11)',
    status: 'auto_quarantined',
    enforced: false,
    risk_score: 80,
    risk_tier: 'high',
    risk_breakdown: [{ rule_id: 'ssh_login_attempt', points: 35, reason: 'Auth', mitre_id: 'T1110' }],
    mitre_tags: [{ id: 'T1110', name: 'Brute Force', tactic: 'Credential Access' }],
    owner_summary: 'Unknown Device (10.10.10.11) tried to sign in to remote control access.',
    last_seen: '2026-12-22T09:00:00Z',
  },
  blocked: {
    id: 3,
    source_ip: '10.10.10.12',
    friendly_name: 'Unknown Device (10.10.10.12)',
    status: 'auto_quarantined',
    enforced: true,
    risk_score: 80,
    risk_tier: 'high',
    risk_breakdown: [{ rule_id: 'smb_share_probe', points: 30, reason: 'Shares', mitre_id: 'T1021.002' }],
    mitre_tags: [{ id: 'T1021.002', name: 'SMB/Windows Admin Shares', tactic: 'Lateral Movement' }],
    owner_summary: 'Unknown Device (10.10.10.12) searched for shared billing folders.',
    last_seen: '2026-12-22T10:58:00Z',
  },
  released: {
    id: 4,
    source_ip: '10.10.10.20',
    friendly_name: 'Front Desk PC',
    status: 'released',
    enforced: false,
    risk_score: 45,
    risk_tier: 'medium',
    risk_breakdown: [],
    mitre_tags: [],
    owner_summary: 'Front Desk PC access restored.',
    last_seen: '2026-12-22T08:00:00Z',
  },
  dismissed: {
    id: 5,
    source_ip: '10.10.10.21',
    friendly_name: 'Unknown Device (10.10.10.21)',
    status: 'dismissed',
    enforced: false,
    risk_score: 40,
    risk_tier: 'medium',
    risk_breakdown: [],
    mitre_tags: [],
    owner_summary: 'Dismissed alert.',
    last_seen: '2026-12-22T07:00:00Z',
  },
}

class MockWebSocket {
  static OPEN = 1
  constructor() {
    this.readyState = 1
    setTimeout(() => this.onopen?.(), 0)
  }
  send() {}
  close() {}
}

beforeEach(() => {
  sessionStorage.clear()
  localStorage.clear()
  globalThis.WebSocket = MockWebSocket
  window.matchMedia = vi.fn().mockImplementation((query) => ({
    matches: false,
    media: query,
    onchange: null,
    addListener: vi.fn(),
    removeListener: vi.fn(),
    addEventListener: vi.fn(),
    removeEventListener: vi.fn(),
    dispatchEvent: vi.fn(),
  }))
})

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})

describe('Pass A.5b Frontend Truthful State & UX Guardrails', () => {
  it('requires Owner PIN + note when disabling Auto-Blocking and shows 429 cleanly', async () => {
    sessionStorage.setItem(
      'hmg_auth_session',
      JSON.stringify({ token: 'tok-owner', actor: 'owner:clinic-staff', role: 'owner' }),
    )

    vi.stubGlobal(
      'fetch',
      vi.fn(async (url, init) => {
        const u = String(url)
        if (u.endsWith('/api/auth/me')) return jsonResponse({ actor: 'owner:clinic-staff', role: 'owner' })
        if (u.endsWith('/api/ws-ticket') && init?.method === 'POST') return jsonResponse({ ticket: 'test-ws-ticket' })
        if (u.endsWith('/api/protection') && (!init?.method || init.method === 'GET')) {
          return jsonResponse({ auto_block: true, auto_block_enabled: true })
        }
        if (u.endsWith('/api/protection') && init?.method === 'POST') {
          return jsonResponse(
            { detail: 'Too many failed login attempts. Try again in 60 seconds.' },
            429,
          )
        }
        if (u.includes('/api/incidents?view=owner')) return jsonResponse([BASE_INCIDENTS.pending])
        if (u.endsWith('/api/devices')) return jsonResponse([])
        return jsonResponse({}, 404)
      }),
    )

    render(<App />)
    const toggle = await screen.findByRole('switch', { name: /toggle automatic blocking/i })
    fireEvent.click(toggle)

    expect(await screen.findByRole('dialog', { name: /turn off automatic blocking/i })).toBeInTheDocument()
    expect(screen.getByText(/will not automatically block threats that are already pending review/i)).toBeInTheDocument()

    const pinInput = screen.getByLabelText(/re-enter staff pin/i)
    expect(pinInput).toHaveAttribute('type', 'password')
    fireEvent.change(pinInput, { target: { value: '9999' } })
    fireEvent.click(screen.getByRole('button', { name: /turn off automatic blocking/i }))

    expect(await screen.findByRole('alert')).toHaveTextContent(/too many failed login attempts/i)
    // Session must remain active (dialog stays visible, not kicked to Login)
    expect(screen.getByRole('dialog', { name: /turn off automatic blocking/i })).toBeInTheDocument()
  })

  it('opens standard confirmation without PIN when analyst disables Auto-Blocking', async () => {
    sessionStorage.setItem(
      'hmg_auth_session',
      JSON.stringify({ token: 'tok-analyst', actor: 'analyst:analyst', role: 'analyst' }),
    )

    vi.stubGlobal(
      'fetch',
      vi.fn(async (url, init) => {
        const u = String(url)
        if (u.endsWith('/api/auth/me')) return jsonResponse({ actor: 'analyst:analyst', role: 'analyst' })
        if (u.endsWith('/api/ws-ticket') && init?.method === 'POST') return jsonResponse({ ticket: 'test-ws-ticket' })
        if (u.endsWith('/api/protection') && (!init?.method || init.method === 'GET')) {
          return jsonResponse({ auto_block: true, auto_block_enabled: true })
        }
        if (u.endsWith('/api/protection') && init?.method === 'POST') {
          return jsonResponse({ auto_block: false, auto_block_enabled: false })
        }
        if (u.includes('/api/incidents')) return jsonResponse([])
        if (u.endsWith('/api/devices')) return jsonResponse([])
        if (u.endsWith('/api/settings')) {
          return jsonResponse({ auto_block_enabled: true, alerts_configured: { webhook: false, telegram: false } })
        }
        if (u.endsWith('/api/firewall/rules')) return jsonResponse({ table: 'inet hmg_guard', set: 'quarantined_ips', raw: '', elements: [], rules: [], count: 0 })
        if (u.includes('/api/audit/verify')) return jsonResponse({ valid: true, checked_records: 0, broken_at_id: null })
        if (u.includes('/api/audit')) return jsonResponse([])
        return jsonResponse({}, 404)
      }),
    )

    render(<App />)
    fireEvent.click(await screen.findByRole('button', { name: /^settings$/i }))
    const toggle = await screen.findByRole('switch', { name: /toggle auto-block high risk/i })
    fireEvent.click(toggle)

    const dialog = await screen.findByRole('dialog', { name: /turn off automatic blocking/i })
    expect(dialog).toBeInTheDocument()
    expect(screen.queryByLabelText(/re-enter staff pin/i)).not.toBeInTheDocument()
    expect(screen.getByText(/will not automatically block threats that are already pending review/i)).toBeInTheDocument()
  })

  it('renders truthful status labels and collapsed Resolved & Dismissed section', () => {
    render(
      <OwnerView
        incidents={[
          BASE_INCIDENTS.pending,
          BASE_INCIDENTS.expired,
          BASE_INCIDENTS.released,
          BASE_INCIDENTS.dismissed,
        ]}
        section="overview"
        autoBlockEnabled={true}
        togglingAutoBlock={false}
        busyAction={null}
        onRequestToggleAutoBlock={vi.fn()}
        onBlockDevice={vi.fn()}
        onRequestUnblock={vi.fn()}
        onDismissIncident={vi.fn()}
        onDownloadBrief={vi.fn()}
      />,
    )

    expect(screen.queryByText(/safe & protected/i)).not.toBeInTheDocument()
    expect(screen.getAllByText(/review needed/i).length).toBeGreaterThanOrEqual(1)
    expect(screen.getAllByText('Block ended').length).toBeGreaterThanOrEqual(1)
    expect(screen.queryByText('Blocked Automatically')).not.toBeInTheDocument()

    const resolvedBtn = screen.getByRole('button', { name: /resolved & dismissed \(2\)/i })
    expect(resolvedBtn).toHaveAttribute('aria-expanded', 'false')
    expect(screen.queryByText('Front Desk PC access restored.')).not.toBeInTheDocument()

    fireEvent.click(resolvedBtn)
    expect(resolvedBtn).toHaveAttribute('aria-expanded', 'true')
    expect(screen.getByText('Front Desk PC access restored.')).toBeInTheDocument()
  })

  it('confirms before unblocking and hides port 8000 / uvicorn on network errors', async () => {
    sessionStorage.setItem(
      'hmg_auth_session',
      JSON.stringify({ token: 'tok-owner', actor: 'owner:clinic-staff', role: 'owner' }),
    )

    const releaseSpy = vi.fn(() => jsonResponse({ release: { action: 'released' }, incidents: [] }))
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url, init) => {
        const u = String(url)
        if (u.endsWith('/api/auth/me')) return jsonResponse({ actor: 'owner:clinic-staff', role: 'owner' })
        if (u.endsWith('/api/ws-ticket') && init?.method === 'POST') return jsonResponse({ ticket: 'test-ws-ticket' })
        if (u.endsWith('/api/protection')) return jsonResponse({ auto_block: true })
        if (u.includes('/api/incidents?view=owner')) return jsonResponse([BASE_INCIDENTS.blocked])
        if (u.endsWith('/api/devices')) return jsonResponse([])
        if (u.includes('/api/release/') && init?.method === 'POST') return releaseSpy()
        return jsonResponse({}, 404)
      }),
    )

    const { unmount } = render(<App />)
    const unblockBtn = await screen.findByRole('button', { name: /unblock device/i })
    fireEvent.click(unblockBtn)

    // Must open confirmation dialog before calling POST /api/release/...
    expect(releaseSpy).not.toHaveBeenCalled()
    expect(await screen.findByRole('dialog', { name: /unblock this device/i })).toBeInTheDocument()
    const confirmButtons = screen.getAllByRole('button', { name: /^unblock device$/i })
    fireEvent.click(confirmButtons[confirmButtons.length - 1])
    await waitFor(() => expect(releaseSpy).toHaveBeenCalledTimes(1))
    unmount()

    // Network failure must NOT leak "port 8000" or "uvicorn"
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        throw new TypeError('Failed to fetch')
      }),
    )
    render(<App />)
    const alert = await screen.findByRole('alert')
    expect(alert.textContent).toMatch(/unable to reach the hmg security shield/i)
    expect(alert.textContent).not.toMatch(/port 8000|uvicorn/i)
  })

  it('renders per-step replay scores and MITRE tags directly from backend payload', async () => {
    const incident = {
      id: 99,
      source_ip: '10.10.10.10',
      friendly_name: 'Unknown Device (10.10.10.10)',
      status: 'auto_quarantined',
      enforced: true,
      risk_score: 77,
      risk_tier: 'high',
      risk_breakdown: [
        { rule_id: 'custom_rule', points: 77, reason: 'Backend rule', mitre_id: 'T9999' },
      ],
      mitre_tags: [
        { id: 'T1110', name: 'Brute Force', tactic: 'Credential Access' },
        { id: 'T1087', name: 'Account Discovery', tactic: 'Discovery' },
      ],
      timeline: [
        { id: 1, timestamp: '2026-12-22T10:00:00Z', honeypot_service: 'ssh_decoy', event_type: 'ssh_login_attempt', details: {} },
        { id: 2, timestamp: '2026-12-22T10:00:10Z', honeypot_service: 'ssh_decoy', event_type: 'ssh_command', details: { command: 'cat /etc/passwd' } },
      ],
      // Deliberately distinct sentinel scores prove UI does NOT recompute locally
      replay_steps: [
        {
          step: 1,
          event_id: 1,
          timestamp: '2026-12-22T10:00:00Z',
          cumulative_score: 17,
          risk_tier: 'noise',
          triggered_rules: ['custom_a'],
          mitre_tags: [{ id: 'T1110', name: 'Brute Force', tactic: 'Credential Access' }],
        },
        {
          step: 2,
          event_id: 2,
          timestamp: '2026-12-22T10:00:10Z',
          cumulative_score: 77,
          risk_tier: 'high',
          triggered_rules: ['custom_a', 'custom_b'],
          mitre_tags: [
            { id: 'T1110', name: 'Brute Force', tactic: 'Credential Access' },
            { id: 'T1087', name: 'Account Discovery', tactic: 'Discovery' },
          ],
        },
      ],
    }

    render(
      <IncidentInspector
        incident={incident}
        loading={false}
        busyAction={null}
        onClose={vi.fn()}
        onBlockDevice={vi.fn()}
        onReleaseDevice={vi.fn()}
        onDismissIncident={vi.fn()}
        onExportIncident={vi.fn()}
      />,
    )

    // Defaults to final backend step (77, NOT client-calculated 80)
    expect(screen.getByText('77')).toBeInTheDocument()
    expect(screen.queryByText('80')).not.toBeInTheDocument()
    expect(screen.getByText(/T1087/).style.color).toBe('var(--hmg-danger)')

    // Step backward to step 1 -> displays backend value 17 (NOT 35) and deactivates T1087
    fireEvent.click(screen.getByRole('button', { name: /previous event/i }))
    expect(await screen.findByText('17', {}, { timeout: 2000 })).toBeInTheDocument()
    expect(screen.getByText('Step 1 / 2')).toBeInTheDocument()
    expect(screen.getByText(/T1110/).style.color).toBe('var(--hmg-danger)')
    expect(screen.getByText(/T1087/).style.color).toBe('var(--hmg-text-muted)')
  })

  it('renders unknown firewall state truthfully when enforced is null', () => {
    const unknownIncident = {
      id: 77,
      source_ip: '10.10.10.44',
      friendly_name: 'Unknown Device (10.10.10.44)',
      status: 'auto_quarantined',
      enforced: null,
      risk_score: 85,
      risk_tier: 'high',
      risk_breakdown: [
        { rule_id: 'ssh_login_attempt', points: 35, reason: 'Auth', mitre_id: 'T1110' },
      ],
      mitre_tags: [
        { id: 'T1110', name: 'Brute Force', tactic: 'Credential Access' },
      ],
      owner_summary: 'Unknown Device (10.10.10.44) tried to sign in to remote control access.',
      last_seen: '2026-12-24T10:00:00Z',
    }

    const { unmount } = render(
      <OwnerView
        incidents={[unknownIncident]}
        devices={[]}
        section="overview"
        autoBlockEnabled
        onRequestToggleAutoBlock={vi.fn()}
        onBlockDevice={vi.fn()}
        onRequestUnblock={vi.fn()}
        onDismissIncident={vi.fn()}
        onDownloadBrief={vi.fn()}
      />,
    )

    expect(screen.getByText('Firewall state unknown')).toBeInTheDocument()
    expect(screen.queryByText(/access blocked/i)).not.toBeInTheDocument()
    expect(screen.getByText('Review needed')).toBeInTheDocument()
    // Blocked Devices KPI must be 0 when enforced is null
    const blockedMetric = screen.getByText('Blocked Devices').parentElement
    expect(blockedMetric.textContent).toContain('0')
    expect(blockedMetric.textContent).not.toContain('1')
    unmount()

    render(
      <IncidentInspector
        incident={unknownIncident}
        loading={false}
        busyAction={null}
        onClose={vi.fn()}
        onBlockDevice={vi.fn()}
        onReleaseDevice={vi.fn()}
        onDismissIncident={vi.fn()}
        onExportIncident={vi.fn()}
      />,
    )

    expect(screen.getByText('UNKNOWN')).toBeInTheDocument()
    expect(screen.queryByText('BLOCK ENDED')).not.toBeInTheDocument()
    expect(screen.queryByText('ENFORCED')).not.toBeInTheDocument()
  })
})
