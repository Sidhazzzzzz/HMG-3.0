import { memo, useEffect, useState } from 'react'
import { formatHostPrimaryTitle } from '../topology/buildTopologyModel'

const HOST_STATUS_COLOR = {
  blocked: 'var(--hmg-danger)',
  review: 'var(--hmg-warn)',
  ended: 'var(--hmg-warn)',
  safe: 'var(--hmg-safe)',
}

const HOST_STATUS_LABEL = {
  owner: {
    blocked: 'Blocked',
    review: 'Review needed',
    ended: 'Block ended',
    safe: 'Normal',
  },
  analyst: {
    blocked: 'BLOCKED',
    review: 'REVIEW',
    ended: 'ENDED',
    safe: 'ALLOW',
  },
}

const OWNER_PROTOCOL_LABEL = {
  HTTP: 'Admin Trap',
  SSH: 'Remote Trap',
  SMB: 'Folder Trap',
  REDIS: 'DB Trap',
}

function usePrefersReducedMotion() {
  const [reduced, setReduced] = useState(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return false
    return window.matchMedia('(prefers-reduced-motion: reduce)').matches
  })

  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return undefined
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)')
    const onChange = (e) => setReduced(e.matches)
    if (mq.addEventListener) {
      mq.addEventListener('change', onChange)
      return () => mq.removeEventListener('change', onChange)
    }
    return undefined
  }, [])

  return reduced
}

function Topology2D({
  model,
  mode = 'analyst',
  selectedIp = null,
  selectedProtocol = null,
  barrierOpen = false,
  replayState = null,
  onSelectIp,
  onSelectProtocol,
  onToggleBarrier,
}) {
  const isOwner = mode === 'owner'
  const reducedMotion = usePrefersReducedMotion()
  const hosts = model.hosts
  const decoys = model.decoys
  const barrierActive = model.barrier.active

  const rowCount = Math.max(hosts.length, decoys.length)
  // Extra bottom margin for the clean Safe Bypass Lane curving around the decoys
  const bypassLaneY = Math.max(256, 76 + rowCount * 50)
  const height = bypassLaneY + 46
  const zoneBottom = height - 22
  const contentTop = 48
  const contentBottom = bypassLaneY - 26
  const contentSpan = Math.max(140, contentBottom - contentTop)
  const centerY = contentTop + contentSpan / 2

  const hostSpacing = contentSpan / Math.max(hosts.length, 1)
  const decoySpacing = contentSpan / Math.max(decoys.length, 1)

  const hostYMap = new Map()
  hosts.forEach((h, idx) => {
    hostYMap.set(h.ip, contentTop + hostSpacing * idx + hostSpacing / 2)
  })

  const decoyYMap = new Map()
  decoys.forEach((d, idx) => {
    decoyYMap.set(d.id, contentTop + decoySpacing * idx + decoySpacing / 2)
  })

  const replayHostY = replayState ? hostYMap.get(replayState.sourceIp) : undefined
  const replayDecoyY =
    replayState && replayState.currentProtocol
      ? decoyYMap.get(replayState.currentProtocol)
      : centerY
  const hasActiveReplay = Boolean(replayState && replayHostY !== undefined)

  const activeReplayLeg1Path = hasActiveReplay
    ? `M 244 ${replayHostY} C 288 ${replayHostY}, 292 ${replayDecoyY}, 334 ${replayDecoyY}`
    : null
  const activeReplayBlockedPath =
    hasActiveReplay && replayState.isFinalBlocked
      ? `M 536 ${replayDecoyY} C 556 ${replayDecoyY}, 556 ${centerY}, 574 ${centerY}`
      : null

  const replayStepTag = hasActiveReplay
    ? replayState.isFinalBlocked
      ? 'Stopped'
      : replayState.currentProtocol
        ? isOwner
          ? OWNER_PROTOCOL_LABEL[replayState.currentProtocol] || 'Trap'
          : replayState.currentProtocol
        : 'Probe'
    : ''

  return (
    <div className="p-3 overflow-x-auto relative">
      {hasActiveReplay && (
        <div
          data-testid="topo-replay-badge"
          className="absolute top-5 right-5 z-10 px-2 py-0.5 rounded border font-mono-tech text-[10px] font-medium flex items-center gap-1.5"
          style={{
            backgroundColor: 'var(--hmg-surface)',
            borderColor: replayState.isFinalBlocked
              ? 'var(--hmg-danger)'
              : 'var(--hmg-warn)',
            color: replayState.isFinalBlocked
              ? 'var(--hmg-danger)'
              : 'var(--hmg-warn)',
          }}
        >
          <span
            className="w-1.5 h-1.5 rounded-full"
            style={{
              backgroundColor: replayState.isFinalBlocked
                ? 'var(--hmg-danger)'
                : 'var(--hmg-warn)',
            }}
          />
          <span>
            Step {replayState.eventIndex + 1} / {Math.max(1, replayState.stepCount)} ·{' '}
            {replayStepTag}
          </span>
        </div>
      )}

      <svg
        viewBox={`0 0 920 ${height}`}
        className="w-full min-w-[720px] h-auto block"
        role="img"
        aria-label={
          isOwner
            ? 'Clinic office security map'
            : 'HMG 2-zone microsegmentation topology'
        }
      >
        {/* Zone Containers */}
        <rect
          x="12"
          y="14"
          width="244"
          height={zoneBottom - 14}
          rx="4"
          style={{ fill: 'var(--hmg-well)', stroke: 'var(--hmg-border)' }}
        />
        <text
          x="24"
          y="33"
          fontSize="10"
          fontFamily="ui-monospace, Menlo, monospace"
          style={{ fill: 'var(--hmg-text-muted)' }}
        >
          {isOwner ? 'CLINIC OFFICE DEVICES' : 'LAN · 10.10.10.0/24'}
        </text>

        <rect
          x="320"
          y="14"
          width="230"
          height={contentBottom - 4}
          rx="4"
          style={{ fill: 'var(--hmg-well)', stroke: 'var(--hmg-border)' }}
        />
        <text
          x="332"
          y="33"
          fontSize="10"
          fontFamily="ui-monospace, Menlo, monospace"
          style={{ fill: 'var(--hmg-text-muted)' }}
        >
          {isOwner ? 'HMG SECURITY SHIELD' : 'GATEWAY · 10.10.10.1'}
        </text>

        <rect
          x="680"
          y="14"
          width="228"
          height={zoneBottom - 14}
          rx="4"
          style={{ fill: 'var(--hmg-well)', stroke: 'var(--hmg-border)' }}
        />
        <text
          x="692"
          y="33"
          fontSize="10"
          fontFamily="ui-monospace, Menlo, monospace"
          style={{ fill: 'var(--hmg-text-muted)' }}
        >
          {isOwner ? 'PROTECTED RECORDS' : 'PROTECTED · 10.10.20.0/24'}
        </text>

        {/* Safe Bypass Lane subtle guide label */}
        <text
          x="435"
          y={bypassLaneY + 14}
          textAnchor="middle"
          fontSize="9"
          fontFamily="ui-monospace, Menlo, monospace"
          style={{ fill: 'var(--hmg-text-muted)' }}
        >
          {isOwner
            ? 'Authorized office traffic bypass lane →'
            : 'Allowed LAN bypass lane (bypasses decoys) →'}
        </text>

        {/* Safe Host Bypass Paths (curving cleanly AROUND decoys straight to Protected Server) */}
        {hosts
          .filter((h) => h.status === 'safe')
          .map((host, idx) => {
            const y = hostYMap.get(host.ip)
            const laneY = bypassLaneY - idx * 6
            const d = `M 244 ${y} C 282 ${y}, 276 ${laneY}, 318 ${laneY} L 656 ${laneY} C 680 ${laneY}, 678 ${centerY + 18}, 694 ${centerY + 18}`
            const isSelected = selectedIp === host.ip
            return (
              <g key={`bypass-${host.ip}`}>
                <path
                  data-testid={`topo-bypass-${host.ip}`}
                  d={d}
                  fill="none"
                  strokeWidth={isSelected ? '2.5' : '1.5'}
                  style={{ stroke: 'var(--hmg-safe)' }}
                />
                {!reducedMotion && (
                  <circle r="3.5" style={{ fill: 'var(--hmg-safe)' }}>
                    <animateMotion
                      dur="3.6s"
                      repeatCount="indefinite"
                      begin={`${idx * 0.8}s`}
                      path={d}
                    />
                  </circle>
                )}
              </g>
            )
          })}

        {/* Threat Host -> Touched Decoys (and Decoy -> Barrier Wall, stopping at barrier when blocked) */}
        {hosts
          .filter((h) => h.status !== 'safe')
          .map((host) => {
            const y = hostYMap.get(host.ip)
            const stroke = HOST_STATUS_COLOR[host.status] || 'var(--hmg-warn)'
            const isSelected = selectedIp === host.ip
            const matchedProtocols = (host.protocols || []).filter((p) =>
              decoyYMap.has(p),
            )
            const targetDecoyYs =
              matchedProtocols.length > 0
                ? matchedProtocols.map((p) => ({
                    id: p,
                    y: decoyYMap.get(p),
                  }))
                : [{ id: 'CENTER', y: centerY }]

            return (
              <g key={`threat-links-${host.ip}`}>
                {targetDecoyYs.map(({ id, y: targetY }) => {
                  const isReplayLeg =
                    hasActiveReplay &&
                    replayState.sourceIp === host.ip &&
                    (replayState.currentProtocol === id ||
                      (!replayState.currentProtocol && id === 'CENTER'))
                  return (
                    <g key={`${host.ip}-${id}`}>
                      <path
                        data-testid={`topo-threat-${host.ip}-${id}`}
                        d={`M 244 ${y} C 288 ${y}, 292 ${targetY}, 334 ${targetY}`}
                        fill="none"
                        strokeWidth={isReplayLeg ? '2.6' : isSelected ? '2.2' : '1.5'}
                        strokeDasharray={host.status === 'blocked' ? '4 3' : undefined}
                        style={{ stroke }}
                      />
                      {/* Blocked attempt stops AT the barrier wall (x=574) — never reaches protected server */}
                      {host.enforced && (
                        <path
                          data-testid={`topo-blocked-stop-${host.ip}-${id}`}
                          d={`M 536 ${targetY} C 556 ${targetY}, 556 ${centerY}, 574 ${centerY}`}
                          fill="none"
                          strokeWidth={
                            isReplayLeg && replayState.isFinalBlocked ? '2.6' : '1.4'
                          }
                          strokeDasharray="4 3"
                          style={{ stroke: 'var(--hmg-danger)' }}
                        />
                      )}
                    </g>
                  )
                })}
              </g>
            )
          })}

        {/* Active Replay Highlight & Traveling Packet Dot */}
        {hasActiveReplay && activeReplayLeg1Path && (
          <g data-testid="topo-active-replay-leg">
            <path
              d={activeReplayLeg1Path}
              fill="none"
              strokeWidth="2.8"
              style={{
                stroke: replayState.isFinalBlocked
                  ? 'var(--hmg-danger)'
                  : 'var(--hmg-warn)',
              }}
            />
            {activeReplayBlockedPath && (
              <path
                d={activeReplayBlockedPath}
                fill="none"
                strokeWidth="2.8"
                strokeDasharray="5 3"
                style={{ stroke: 'var(--hmg-danger)' }}
              />
            )}
            {!reducedMotion && (
              <circle
                key={`replay-dot-${replayState.incidentId}-${replayState.eventIndex}`}
                r="4.5"
                style={{
                  fill: replayState.isFinalBlocked
                    ? 'var(--hmg-danger)'
                    : 'var(--hmg-warn)',
                  stroke: 'var(--hmg-surface)',
                  strokeWidth: '1.2',
                }}
              >
                <animateMotion
                  key={`replay-anim-${replayState.incidentId}-${replayState.eventIndex}`}
                  dur="0.85s"
                  repeatCount="1"
                  fill="freeze"
                  path={
                    activeReplayBlockedPath
                      ? `${activeReplayLeg1Path} ${activeReplayBlockedPath.replace(/^M\s+[\d.]+\s+[\d.]+\s+/, '')}`
                      : activeReplayLeg1Path
                  }
                />
              </circle>
            )}
          </g>
        )}

        {/* LAN Host Nodes (ALL hosts — no cap) */}
        {hosts.map((host) => {
          const y = hostYMap.get(host.ip)
          const stroke = HOST_STATUS_COLOR[host.status] || 'var(--hmg-safe)'
          const isSelected = selectedIp === host.ip
          const isReplaySource =
            hasActiveReplay && replayState.sourceIp === host.ip
          const primaryLabel = isOwner
            ? host.ownerName
            : formatHostPrimaryTitle(host.friendlyName, host.ip)
          const displayLabel =
            primaryLabel.length > 26 ? `${primaryLabel.slice(0, 25)}…` : primaryLabel
          const statusText =
            HOST_STATUS_LABEL[isOwner ? 'owner' : 'analyst'][host.status]
          const subText = isOwner ? statusText : `${host.ip} · ${statusText}`

          return (
            <g
              key={host.ip}
              role="button"
              tabIndex={0}
              aria-label={`Filter by ${primaryLabel}`}
              data-testid={`topo-host-${host.ip}`}
              className="cursor-pointer"
              onClick={() => onSelectIp?.(host.ip)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault()
                  onSelectIp?.(host.ip)
                }
              }}
            >
              <rect
                x="24"
                y={y - 19}
                width="220"
                height="38"
                rx="4"
                strokeWidth={isSelected || isReplaySource ? '2.2' : '1'}
                style={{
                  fill: isSelected ? 'var(--hmg-hover)' : 'var(--hmg-surface)',
                  stroke: isSelected ? 'var(--hmg-text-primary)' : stroke,
                }}
              />
              <circle cx="38" cy={y - 5} r="3" style={{ fill: stroke }} />
              <text
                x="48"
                y={y - 1}
                fontSize="10.5"
                fontWeight="600"
                style={{ fill: 'var(--hmg-text-primary)' }}
              >
                {displayLabel}
              </text>
              <text
                x="38"
                y={y + 12}
                fontSize="9.5"
                fontFamily="ui-monospace, Menlo, monospace"
                style={{
                  fill:
                    host.status === 'blocked'
                      ? 'var(--hmg-danger)'
                      : host.status === 'review' || host.status === 'ended'
                        ? 'var(--hmg-warn)'
                        : 'var(--hmg-text-secondary)',
                }}
              >
                {subText}
              </text>
            </g>
          )
        })}

        {/* 4 Decoy Sensor Nodes (click-to-filter by protocol) */}
        {decoys.map((decoy) => {
          const y = decoyYMap.get(decoy.id)
          const isSelected = selectedProtocol === decoy.id
          const isReplayTarget =
            hasActiveReplay && replayState.currentProtocol === decoy.id
          const hasHits = decoy.hits > 0
          const stroke = isSelected
            ? 'var(--hmg-text-primary)'
            : isReplayTarget
              ? 'var(--hmg-warn)'
              : hasHits
                ? 'var(--hmg-warn)'
                : 'var(--hmg-border-strong)'

          return (
            <g
              key={decoy.id}
              role="button"
              tabIndex={0}
              aria-label={`Filter by ${isOwner ? decoy.ownerLabel : decoy.label}`}
              data-testid={`topo-decoy-${decoy.id}`}
              data-replay-active={isReplayTarget ? 'true' : 'false'}
              className="cursor-pointer"
              onClick={() => onSelectProtocol?.(decoy.id)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault()
                  onSelectProtocol?.(decoy.id)
                }
              }}
            >
              <rect
                x="334"
                y={y - 18}
                width="202"
                height="36"
                rx="4"
                strokeWidth={isSelected || isReplayTarget ? '2.4' : '1'}
                style={{
                  fill:
                    isSelected || isReplayTarget
                      ? 'var(--hmg-hover)'
                      : 'var(--hmg-surface)',
                  stroke,
                }}
              />
              <text
                x="346"
                y={y - 2}
                fontSize="10.5"
                fontWeight="600"
                fontFamily={isOwner ? undefined : 'ui-monospace, Menlo, monospace'}
                style={{ fill: 'var(--hmg-text-primary)' }}
              >
                {isOwner ? decoy.ownerLabel : decoy.label}
              </text>
              <text
                x="524"
                y={y + 4}
                textAnchor="end"
                fontSize="9.5"
                fontFamily="ui-monospace, Menlo, monospace"
                style={{
                  fill: hasHits ? 'var(--hmg-warn)' : 'var(--hmg-text-muted)',
                }}
              >
                {decoy.hits} {decoy.hits === 1 ? 'hit' : 'hits'}
              </text>
              {!barrierActive && (
                <line
                  x1="536"
                  y1={y}
                  x2="574"
                  y2={centerY}
                  strokeWidth="1"
                  style={{ stroke: 'var(--hmg-border-strong)' }}
                />
              )}
            </g>
          )
        })}

        {/* Enforcement Barrier Gate */}
        <g
          role={barrierActive ? 'button' : undefined}
          tabIndex={barrierActive ? 0 : undefined}
          aria-label={
            barrierActive
              ? isOwner
                ? 'View blocked devices'
                : 'Inspect active nftables barrier'
              : 'Barrier idle'
          }
          data-testid="topo-barrier"
          className={barrierActive ? 'cursor-pointer' : undefined}
          onClick={() => {
            if (barrierActive) onToggleBarrier?.()
          }}
          onKeyDown={(e) => {
            if (barrierActive && (e.key === 'Enter' || e.key === ' ')) {
              e.preventDefault()
              onToggleBarrier?.()
            }
          }}
        >
          <rect
            x="574"
            y={centerY - 40}
            width="82"
            height="80"
            rx="4"
            strokeWidth={barrierOpen ? '2' : '1.5'}
            style={{
              fill: 'var(--hmg-surface)',
              stroke: barrierActive ? 'var(--hmg-danger)' : 'var(--hmg-safe)',
            }}
          />
          {barrierActive && (
            <g
              strokeWidth="2"
              style={{ stroke: 'var(--hmg-danger)' }}
              aria-hidden="true"
            >
              <line x1="569" y1={centerY - 5} x2="579" y2={centerY + 5} />
              <line x1="579" y1={centerY - 5} x2="569" y2={centerY + 5} />
            </g>
          )}
          <text
            x="615"
            y={centerY - 10}
            textAnchor="middle"
            fontSize="9.5"
            fontWeight="700"
            fontFamily="ui-monospace, Menlo, monospace"
            style={{
              fill: barrierActive ? 'var(--hmg-danger)' : 'var(--hmg-safe)',
            }}
          >
            {isOwner ? 'SHIELD' : 'nftables'}
          </text>
          <text
            x="615"
            y={centerY + 6}
            textAnchor="middle"
            fontSize="9.5"
            fontFamily="ui-monospace, Menlo, monospace"
            style={{ fill: 'var(--hmg-text-primary)' }}
          >
            {isOwner
              ? barrierActive
                ? `${model.barrier.count} Blocked`
                : 'Standing by'
              : `${model.barrier.count} DROP`}
          </text>
          {barrierActive && (
            <text
              x="615"
              y={centerY + 22}
              textAnchor="middle"
              fontSize="8.5"
              style={{ fill: 'var(--hmg-text-muted)' }}
            >
              Click to view
            </text>
          )}
        </g>

        {/* Protected Zone Node */}
        <rect
          x="694"
          y={centerY - 40}
          width="200"
          height="80"
          rx="4"
          style={{ fill: 'var(--hmg-surface)', stroke: 'var(--hmg-safe)' }}
        />
        <circle cx="712" cy={centerY - 14} r="3" style={{ fill: 'var(--hmg-safe)' }} />
        <text
          x="722"
          y={centerY - 10}
          fontSize="11"
          fontWeight="600"
          style={{ fill: 'var(--hmg-text-primary)' }}
        >
          {isOwner ? model.protectedTarget.ownerName : model.protectedTarget.name}
        </text>
        <text
          x="712"
          y={centerY + 8}
          fontSize="9.5"
          fontFamily="ui-monospace, Menlo, monospace"
          style={{ fill: 'var(--hmg-text-secondary)' }}
        >
          {isOwner ? 'Clinic Billing Server' : `${model.protectedTarget.ip}:8080`}
        </text>
        <text
          x="712"
          y={centerY + 24}
          fontSize="9"
          fontFamily="ui-monospace, Menlo, monospace"
          style={{ fill: 'var(--hmg-safe)' }}
        >
          {isOwner ? 'GUARDED' : 'PROTECTED'}
        </text>
      </svg>
    </div>
  )
}

export default memo(Topology2D)
