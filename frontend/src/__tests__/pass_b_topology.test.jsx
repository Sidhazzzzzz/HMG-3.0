import '@testing-library/jest-dom/vitest'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import * as api from '../api'
import { buildReplayState, buildTopologyModel } from '../topology/buildTopologyModel'
import OwnerView from '../components/OwnerView'
import DetectiveView from '../components/DetectiveView'
import Topology2D from '../components/Topology2D'
import TopologyView from '../components/TopologyView'
import WebGLErrorBoundary from '../components/WebGLErrorBoundary'

afterEach(() => {
  cleanup()
  localStorage.clear()
  vi.restoreAllMocks()
})

const SAMPLE_DEVICES = [
  { id: 1, ip_address: '10.10.10.10', friendly_name: 'Unknown Device (10.10.10.10)', event_count: 5 },
  { id: 2, ip_address: '10.10.10.11', friendly_name: 'Unknown Device (10.10.10.11)', event_count: 2 },
  { id: 3, ip_address: '10.10.10.12', friendly_name: 'Lab Laptop', event_count: 1 },
  { id: 4, ip_address: '10.10.10.13', friendly_name: 'Nurse Tablet', event_count: 1 },
  { id: 5, ip_address: '10.10.10.14', friendly_name: 'Reception Printer', event_count: 1 },
  { id: 6, ip_address: '10.10.10.15', friendly_name: 'Imaging PC', event_count: 1 },
  { id: 7, ip_address: '10.10.10.20', friendly_name: 'Front Desk PC', event_count: 3 },
]

const SAMPLE_INCIDENTS = [
  {
    id: 101,
    source_ip: '10.10.10.10',
    friendly_name: 'Unknown Device (10.10.10.10)',
    status: 'auto_quarantined',
    enforced: true,
    risk_score: 80,
    risk_tier: 'high',
    risk_breakdown: [
      { rule_id: 'ssh_login_attempt', points: 35, reason: 'SSH', mitre_id: 'T1110' },
      { rule_id: 'ssh_post_login_recon', points: 45, reason: 'Recon', mitre_id: 'T1087' },
    ],
    mitre_tags: [{ id: 'T1110', name: 'Brute Force', tactic: 'Credential Access' }],
    iocs: { commands: ['cat /etc/passwd'] },
    last_seen: '2026-12-22T11:00:00Z',
  },
  {
    id: 102,
    source_ip: '10.10.10.11',
    friendly_name: 'Unknown Device (10.10.10.11)',
    status: 'pending_approval',
    enforced: false,
    risk_score: 45,
    risk_tier: 'medium',
    risk_breakdown: [
      { rule_id: 'http_sensitive_path', points: 25, reason: 'HTTP', mitre_id: 'T1190' },
      { rule_id: 'http_multiple_probes', points: 20, reason: 'Multi', mitre_id: 'T1595.003' },
    ],
    mitre_tags: [{ id: 'T1190', name: 'Exploit Public-Facing Application', tactic: 'Initial Access' }],
    iocs: { paths: ['/admin'] },
    last_seen: '2026-12-22T11:01:00Z',
  },
]

const SAMPLE_FW = {
  table: 'inet hmg_guard',
  set: 'quarantined_ips',
  raw: '',
  elements: [{ ip: '10.10.10.10', timeout: '1h', expires: '59m' }],
  rules: [{ ip: '10.10.10.10', timeout: '1h', expires: '59m' }],
  count: 1,
}

describe('Pass B Interactive Topology & Shared Filters', () => {
  it('buildTopologyModel renders >4 devices without dropping any', () => {
    const model = buildTopologyModel({
      devices: SAMPLE_DEVICES,
      incidents: SAMPLE_INCIDENTS,
      firewallRules: SAMPLE_FW.elements,
    })

    expect(model.hosts.length).toBe(7)
    for (const dev of SAMPLE_DEVICES) {
      expect(model.hosts.some((h) => h.ip === dev.ip_address)).toBe(true)
    }
    expect(model.hosts.find((h) => h.ip === '10.10.10.10')?.status).toBe('blocked')
    expect(model.hosts.find((h) => h.ip === '10.10.10.11')?.status).toBe('review')
    expect(model.hosts.find((h) => h.ip === '10.10.10.20')?.status).toBe('safe')
    expect(model.barrier.active).toBe(true)
    expect(model.barrier.enforcedIps).toEqual(['10.10.10.10'])
    expect(model.decoys.find((d) => d.id === 'SSH')?.hits).toBe(1)
    expect(model.decoys.find((d) => d.id === 'HTTP')?.hits).toBe(1)
  })

  it('clicking a LAN host or decoy in Topology2D filters incidents and shows Clear filter', () => {
    render(
      <DetectiveView
        section="overview"
        incidents={SAMPLE_INCIDENTS}
        devices={SAMPLE_DEVICES}
        selectedIncidentDetail={null}
        inspectorOpen={false}
        detailLoading={false}
        firewallState={SAMPLE_FW}
        firewallLoading={false}
        auditEntries={[]}
        auditVerifyResult={null}
        verifyingAudit={false}
        autoBlockEnabled={true}
        togglingAutoBlock={false}
        alertsConfigured={{ webhook: false, telegram: false }}
        busyAction={null}
        onOpenInspector={vi.fn()}
        onCloseInspector={vi.fn()}
        onToggleAutoBlock={vi.fn()}
        onBlockDevice={vi.fn()}
        onReleaseDevice={vi.fn()}
        onDismissIncident={vi.fn()}
        onExportIncident={vi.fn()}
        onRefreshFirewall={vi.fn()}
        onVerifyAudit={vi.fn()}
      />,
    )

    // Initially both incidents appear in table
    expect(screen.getByText('#101')).toBeInTheDocument()
    expect(screen.getByText('#102')).toBeInTheDocument()

    // Click LAN host 10.10.10.10 -> only #101 remains
    fireEvent.click(screen.getByTestId('topo-host-10.10.10.10'))
    expect(screen.getByText('#101')).toBeInTheDocument()
    expect(screen.queryByText('#102')).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: /clear filter/i })).toBeInTheDocument()

    // Clear filter restores both
    fireEvent.click(screen.getByRole('button', { name: /clear filter/i }))
    expect(screen.getByText('#101')).toBeInTheDocument()
    expect(screen.getByText('#102')).toBeInTheDocument()

    // Click HTTP decoy -> only #102 remains
    fireEvent.click(screen.getByTestId('topo-decoy-HTTP'))
    expect(screen.queryByText('#101')).not.toBeInTheDocument()
    expect(screen.getByText('#102')).toBeInTheDocument()
  })

  it('clicking the active crimson barrier opens popover with enforced IPs and Release action', () => {
    const releaseSpy = vi.fn()
    render(
      <TopologyView
        devices={SAMPLE_DEVICES}
        incidents={SAMPLE_INCIDENTS}
        firewallRules={SAMPLE_FW.elements}
        mode="analyst"
        onReleaseIp={releaseSpy}
      />,
    )

    fireEvent.click(screen.getByTestId('topo-barrier'))
    expect(screen.getByRole('region', { name: /enforced blocked ips/i })).toBeInTheDocument()
    expect(screen.getByText(/active nftables drop entries \(1\)/i)).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: /^release$/i }))
    expect(releaseSpy).toHaveBeenCalledWith('10.10.10.10')
  })

  it('adapts labels strictly by role (owner hides jargon, analyst shows technical details)', () => {
    const model = buildTopologyModel({
      devices: SAMPLE_DEVICES,
      incidents: SAMPLE_INCIDENTS,
      firewallRules: SAMPLE_FW.elements,
    })

    const { container, rerender } = render(
      <Topology2D model={model} mode="owner" />,
    )
    const ownerText = container.textContent || ''
    expect(ownerText).toContain('CLINIC OFFICE DEVICES')
    expect(ownerText).toContain('HMG SECURITY SHIELD')
    expect(ownerText).toContain('Patient & Billing Records')
    expect(ownerText).not.toMatch(/nftables|:8088|:2222|:4450|:6379|10\.10\.20\.50|10\.10\.10\.0\/24/)

    rerender(<Topology2D model={model} mode="analyst" />)
    const analystText = container.textContent || ''
    expect(analystText).toContain('nftables')
    expect(analystText).toContain(':8088')
    expect(analystText).toContain(':2222')
    expect(analystText).toContain(':4450')
    expect(analystText).toContain(':6379')
    expect(analystText).toContain('10.10.20.50')
  })

  it('WebGLErrorBoundary falls back cleanly to Topology2D on WebGL failure', () => {
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
    const onFallback = vi.fn()
    const model = buildTopologyModel({
      devices: SAMPLE_DEVICES.slice(0, 2),
      incidents: [],
      firewallRules: [],
    })

    function BrokenWebGL() {
      throw new Error('WebGL context unavailable')
    }

    render(
      <WebGLErrorBoundary
        onFallback={onFallback}
        fallback={<Topology2D model={model} mode="analyst" />}
      >
        <BrokenWebGL />
      </WebGLErrorBoundary>,
    )

    expect(onFallback).toHaveBeenCalledTimes(1)
    expect(screen.getByRole('img', { name: /2-zone microsegmentation topology/i })).toBeInTheDocument()
    errorSpy.mockRestore()
  })

  it('safe host renders bypass path to protected zone while blocked threat stops at barrier', () => {
    const model = buildTopologyModel({
      devices: SAMPLE_DEVICES,
      incidents: SAMPLE_INCIDENTS,
      firewallRules: SAMPLE_FW.elements,
    })

    render(<Topology2D model={model} mode="analyst" />)

    // Safe host bypasses decoys and reaches protected zone
    expect(screen.getByTestId('topo-bypass-10.10.10.20')).toBeInTheDocument()
    // Threat host renders always-visible label and terminates AT barrier when enforced
    expect(screen.getByTestId('topo-host-10.10.10.10')).toHaveTextContent('10.10.10.10')
    expect(screen.getByTestId('topo-threat-10.10.10.10-SSH')).toBeInTheDocument()
    expect(screen.getByTestId('topo-blocked-stop-10.10.10.10-SSH')).toBeInTheDocument()
    expect(screen.queryByTestId('topo-bypass-10.10.10.10')).not.toBeInTheDocument()
  })

  it('replayState highlights active decoy/path and shows step badge in Topology2D', () => {
    const model = buildTopologyModel({
      devices: SAMPLE_DEVICES,
      incidents: SAMPLE_INCIDENTS,
      firewallRules: SAMPLE_FW.elements,
    })

    render(
      <Topology2D
        model={model}
        mode="analyst"
        replayState={{
          incidentId: 101,
          sourceIp: '10.10.10.10',
          status: 'auto_quarantined',
          enforced: true,
          eventIndex: 1,
          stepCount: 2,
          currentEvent: {
            honeypot_service: 'ssh_decoy',
            event_type: 'ssh_command',
          },
          currentProtocol: 'SSH',
          isFinalBlocked: true,
          playing: false,
        }}
      />,
    )

    expect(screen.getByTestId('topo-decoy-SSH')).toHaveAttribute('data-replay-active', 'true')
    expect(screen.getByTestId('topo-active-replay-leg')).toBeInTheDocument()
    expect(screen.getByTestId('topo-replay-badge')).toHaveTextContent('Step 2 / 2 · Stopped')
  })

  it('TopologyView renders Replay button and Overview / Track toggle and clicking Track starts Replay', async () => {
    const detailSpy = vi.spyOn(api, 'fetchIncidentDetail').mockResolvedValue({
      ...SAMPLE_INCIDENTS[0],
      timeline: [
        {
          id: 1,
          timestamp: '2026-12-22T11:00:00Z',
          honeypot_service: 'ssh_decoy',
          event_type: 'ssh_login_attempt',
          details: {},
        },
        {
          id: 2,
          timestamp: '2026-12-22T11:00:10Z',
          honeypot_service: 'ssh_decoy',
          event_type: 'ssh_command',
          details: { command: 'cat /etc/passwd' },
        },
      ],
    })

    localStorage.setItem('hmg_topology_mode', '3d')
    render(
      <TopologyView
        devices={SAMPLE_DEVICES}
        incidents={SAMPLE_INCIDENTS}
        firewallRules={SAMPLE_FW.elements}
        mode="analyst"
      />,
    )

    expect(screen.getByRole('button', { name: /replay/i })).toBeInTheDocument()
    expect(screen.getByRole('group', { name: /camera mode/i })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /^overview$/i })).toBeInTheDocument()

    const trackBtn = screen.getByRole('button', { name: /^track$/i })
    expect(trackBtn).toBeInTheDocument()
    expect(trackBtn).toHaveAttribute('title', 'Track the attack packet during Replay')

    fireEvent.click(trackBtn)

    await waitFor(() => {
      expect(detailSpy).toHaveBeenCalledWith(101)
      expect(screen.getByRole('button', { name: /pause replay/i })).toBeInTheDocument()
    })
  })

  it('OwnerView renders server behavior_chips, decoy hits, and threat lines from reduced Owner payload', () => {
    const reducedOwnerIncidents = [
      {
        id: 202,
        source_ip: '10.10.10.10',
        device_name: 'Unknown Device (10.10.10.10)',
        friendly_name: 'Unknown Device (10.10.10.10)',
        status: 'auto_quarantined',
        enforced: true,
        blocking_failed: false,
        reason: 'Stopped automatically.',
        owner_summary: 'Stopped automatically.',
        event_count: 2,
        first_seen: '2026-12-27T09:30:00Z',
        last_seen: '2026-12-27T09:30:10Z',
        protocols: ['HTTP', 'REDIS'],
        behavior_chips: [
          'Probed Admin Login',
          'Tried to Wipe or Reconfigure Database',
        ],
      },
    ]

    render(
      <OwnerView
        incidents={reducedOwnerIncidents}
        devices={[
          {
            id: 1,
            ip_address: '10.10.10.10',
            friendly_name: 'Unknown Device (10.10.10.10)',
            event_count: 2,
          },
        ]}
        section="overview"
        autoBlockEnabled
        onRequestToggleAutoBlock={vi.fn()}
        onBlockDevice={vi.fn()}
        onRequestUnblock={vi.fn()}
        onDismissIncident={vi.fn()}
        onDownloadBrief={vi.fn()}
      />,
    )

    expect(screen.getByText('Probed Admin Login')).toBeInTheDocument()
    expect(screen.getByText('Tried to Wipe or Reconfigure Database')).toBeInTheDocument()
    expect(screen.queryByText('Checked Decoy Portal')).not.toBeInTheDocument()

    // Non-zero decoy hits & threat-to-decoy lines derived from reduced protocols field
    expect(screen.getByTestId('topo-threat-10.10.10.10-HTTP')).toBeInTheDocument()
    expect(screen.getByTestId('topo-threat-10.10.10.10-REDIS')).toBeInTheDocument()
    expect(screen.getByTestId('topo-decoy-HTTP')).toHaveTextContent('1 hit')
    expect(screen.getByTestId('topo-decoy-REDIS')).toHaveTextContent('1 hit')
    expect(screen.getByTestId('topo-decoy-SSH')).toHaveTextContent('0 hits')
    expect(screen.getByTestId('topo-decoy-SMB')).toHaveTextContent('0 hits')
  })

  it('buildReplayState treats enforced: null as not blocked (B20)', () => {
    const state = buildReplayState({
      incident: {
        id: 303,
        source_ip: '10.10.10.10',
        status: 'auto_quarantined',
        enforced: null,
      },
      timeline: [
        { id: 1, honeypot_service: 'ssh_decoy', event_type: 'ssh_login_attempt' },
      ],
      eventIndex: 0,
      playing: false,
    })

    expect(state.enforced).toBe(false)
    expect(state.isFinalBlocked).toBe(false)
  })
})
