import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Pause, Play, RotateCcw, X } from 'lucide-react'
import { fetchIncidentDetail } from '../api'
import { buildReplayState, buildTopologyModel } from '../topology/buildTopologyModel'
import Topology2D from './Topology2D'
import WebGLErrorBoundary from './WebGLErrorBoundary'

const loadTopology3D = () => import('./Topology3D')
const LazyTopology3D = lazy(loadTopology3D)
const MODE_KEY = 'hmg_topology_mode'

function getInitialRenderMode() {
  try {
    const saved = localStorage.getItem(MODE_KEY)
    if (saved === '2d' || saved === '3d') return saved
  } catch {
    // Ignore storage errors.
  }
  return '2d'
}

export default function TopologyView({
  devices = [],
  incidents = [],
  firewallRules = [],
  mode = 'analyst',
  selectedIp = null,
  selectedProtocol = null,
  replayState = null,
  onReplayStateChange,
  onSelectIp,
  onSelectProtocol,
  onClearFilters,
  onReleaseIp,
}) {
  const isOwner = mode === 'owner'
  const [renderMode, setRenderMode] = useState(getInitialRenderMode)
  const [cameraMode, setCameraMode] = useState('overview')
  const [barrierOpen, setBarrierOpen] = useState(false)
  const [resetTrigger, setResetTrigger] = useState(0)

  const [internalReplay, setInternalReplay] = useState(null)
  const [headerLoading, setHeaderLoading] = useState(false)
  const [headerSession, setHeaderSession] = useState(null)
  const timelineCacheRef = useRef(new Map())

  const model = useMemo(
    () => buildTopologyModel({ devices, incidents, firewallRules }),
    [devices, incidents, firewallRules],
  )

  const effectiveReplay =
    incidents.length === 0 ? null : replayState || internalReplay

  const pushReplayState = useCallback(
    (next) => {
      if (onReplayStateChange) {
        onReplayStateChange(next)
      } else {
        setInternalReplay(next)
      }
    },
    [onReplayStateChange],
  )

  // Advance header-driven replay smoothly
  useEffect(() => {
    if (!headerSession || !headerSession.playing) return undefined
    if (!headerSession.timeline || headerSession.timeline.length === 0) {
      return undefined
    }

    const timer = setInterval(() => {
      setHeaderSession((prev) => {
        if (!prev || !prev.playing) return prev
        const nextIdx = prev.eventIndex + 1
        if (nextIdx >= prev.timeline.length) {
          pushReplayState(
            buildReplayState({
              incident: prev.incident,
              timeline: prev.timeline,
              eventIndex: prev.timeline.length - 1,
              playing: false,
            }),
          )
          return { ...prev, playing: false }
        }
        pushReplayState(
          buildReplayState({
            incident: prev.incident,
            timeline: prev.timeline,
            eventIndex: nextIdx,
            playing: true,
          }),
        )
        return { ...prev, eventIndex: nextIdx }
      })
    }, 1500)
    return () => clearInterval(timer)
  }, [headerSession, pushReplayState])

  async function startReplay() {
    const latestIncident =
      incidents.find((inc) => inc.id === effectiveReplay?.incidentId) ||
      incidents[0]
    if (!latestIncident) return

    let timeline = timelineCacheRef.current.get(latestIncident.id)
    if (
      !timeline &&
      Array.isArray(latestIncident.timeline) &&
      latestIncident.timeline.length > 0
    ) {
      timeline = latestIncident.timeline.filter(
        (ev) => ev?.event_type !== 'connect_only',
      )
      timelineCacheRef.current.set(latestIncident.id, timeline)
    }

    if (!timeline) {
      setHeaderLoading(true)
      try {
        const detail = await fetchIncidentDetail(latestIncident.id)
        timeline = (detail?.timeline || []).filter(
          (ev) => ev?.event_type !== 'connect_only',
        )
        timelineCacheRef.current.set(latestIncident.id, timeline)
      } catch {
        timeline = []
      } finally {
        setHeaderLoading(false)
      }
    }

    if (!timeline || timeline.length === 0) return

    const startIndex =
      effectiveReplay &&
      effectiveReplay.incidentId === latestIncident.id &&
      effectiveReplay.eventIndex < timeline.length - 1
        ? effectiveReplay.eventIndex
        : 0

    setHeaderSession({
      incident: latestIncident,
      timeline,
      eventIndex: startIndex,
      playing: true,
    })
    pushReplayState(
      buildReplayState({
        incident: latestIncident,
        timeline,
        eventIndex: startIndex,
        playing: true,
      }),
    )
  }

  async function handleHeaderReplayToggle() {
    if (effectiveReplay?.playing) {
      if (headerSession) {
        setHeaderSession((prev) => (prev ? { ...prev, playing: false } : null))
      }
      pushReplayState({ ...effectiveReplay, playing: false })
      return
    }
    await startReplay()
  }

  async function handleCameraModeSelect(nextMode) {
    setCameraMode(nextMode)
    if (nextMode === 'track' && !effectiveReplay?.playing) {
      await startReplay()
    }
  }

  function handleModeChange(next) {
    setRenderMode(next)
    try {
      localStorage.setItem(MODE_KEY, next)
    } catch {
      // Ignore storage errors.
    }
  }

  function handleSelectIp(ip) {
    onSelectIp?.(selectedIp === ip ? null : ip)
  }

  function handleSelectProtocol(proto) {
    onSelectProtocol?.(selectedProtocol === proto ? null : proto)
  }

  const hasFilter = Boolean(selectedIp || selectedProtocol)
  const filterLabel = selectedIp
    ? isOwner
      ? model.hosts.find((h) => h.ip === selectedIp)?.ownerName ||
        'Unrecognized Office Device'
      : selectedIp
    : selectedProtocol
  const fallback2D = (
    <Topology2D
      model={model}
      mode={mode}
      selectedIp={selectedIp}
      selectedProtocol={selectedProtocol}
      barrierOpen={barrierOpen}
      replayState={effectiveReplay}
      onSelectIp={handleSelectIp}
      onSelectProtocol={handleSelectProtocol}
      onToggleBarrier={() => setBarrierOpen((open) => !open)}
    />
  )

  return (
    <section
      className="border rounded-md overflow-hidden relative"
      style={{
        backgroundColor: 'var(--hmg-surface)',
        borderColor: 'var(--hmg-border)',
      }}
    >
      {/* Header */}
      <div
        className="px-4 min-h-10 py-1.5 border-b flex flex-wrap items-center justify-between gap-2"
        style={{ borderColor: 'var(--hmg-border)' }}
      >
        <div className="flex flex-wrap items-center gap-2 min-w-0">
          <h3 className="text-xs font-semibold tracking-tight">
            {isOwner
              ? 'How HMG Protects Your Office'
              : '2-Zone Microsegmentation Topology'}
          </h3>
          {!isOwner && (
            <span
              className="font-mono-tech text-[11px]"
              style={{ color: 'var(--hmg-text-muted)' }}
            >
              {model.hosts.length} hosts · 10.10.10.0/24 → 10.10.20.50
            </span>
          )}
          {hasFilter && (
            <button
              type="button"
              onClick={onClearFilters}
              className="inline-flex items-center gap-1 px-2 py-0.5 rounded border text-[11px] font-mono-tech"
              style={{
                borderColor: 'var(--hmg-text-primary)',
                color: 'var(--hmg-text-primary)',
                backgroundColor: 'var(--hmg-well)',
              }}
            >
              <span>Filter: {filterLabel}</span>
              <X className="w-3 h-3" />
              <span>Clear filter</span>
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {incidents.length > 0 && (
            <button
              type="button"
              disabled={headerLoading}
              onClick={handleHeaderReplayToggle}
              aria-label={effectiveReplay?.playing ? 'Pause replay' : 'Replay'}
              className="h-7 px-2 rounded border text-[11px] font-medium inline-flex items-center gap-1 disabled:opacity-50"
              style={{
                borderColor: effectiveReplay?.playing
                  ? 'var(--hmg-warn)'
                  : 'var(--hmg-border)',
                color: effectiveReplay?.playing
                  ? 'var(--hmg-warn)'
                  : 'var(--hmg-text-primary)',
                backgroundColor: 'var(--hmg-well)',
              }}
            >
              {effectiveReplay?.playing ? (
                <Pause className="w-3 h-3" />
              ) : (
                <Play className="w-3 h-3" />
              )}
              <span>
                {headerLoading
                  ? 'Loading…'
                  : effectiveReplay?.playing
                    ? 'Pause'
                    : 'Replay'}
              </span>
            </button>
          )}

          {renderMode === '3d' && (
            <>
              <div
                role="group"
                aria-label="Camera mode"
                className="flex items-center p-0.5 rounded border"
                style={{
                  backgroundColor: 'var(--hmg-well)',
                  borderColor: 'var(--hmg-border)',
                }}
              >
                {[
                  { id: 'overview', label: 'Overview' },
                  { id: 'track', label: 'Track' },
                ].map((opt) => {
                  const active = cameraMode === opt.id
                  const isTrack = opt.id === 'track'
                  const disabled = isTrack && incidents.length === 0
                  const title = isTrack
                    ? disabled
                      ? 'No incidents to replay'
                      : 'Track the attack packet during Replay'
                    : 'Elevated overview camera'
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      disabled={disabled}
                      title={title}
                      onClick={() => handleCameraModeSelect(opt.id)}
                      className="px-2 py-0.5 text-[11px] font-mono-tech rounded transition-colors disabled:opacity-40 disabled:cursor-not-allowed"
                      style={{
                        backgroundColor: active
                          ? 'var(--hmg-cta-bg)'
                          : 'transparent',
                        color: active
                          ? 'var(--hmg-cta-fg)'
                          : 'var(--hmg-text-secondary)',
                      }}
                    >
                      {opt.label}
                    </button>
                  )
                })}
              </div>

              <button
                type="button"
                onClick={() => {
                  setCameraMode('overview')
                  setResetTrigger((n) => n + 1)
                }}
                className="h-7 px-2 rounded border text-[11px] font-medium inline-flex items-center gap-1"
                style={{
                  borderColor: 'var(--hmg-border)',
                  color: 'var(--hmg-text-secondary)',
                  backgroundColor: 'var(--hmg-well)',
                }}
              >
                <RotateCcw className="w-3 h-3" />
                <span>Reset View</span>
              </button>
            </>
          )}

          <div
            role="group"
            aria-label="Topology renderer"
            onMouseEnter={() => {
              loadTopology3D()
            }}
            onFocus={() => {
              loadTopology3D()
            }}
            className="flex items-center p-0.5 rounded border"
            style={{
              backgroundColor: 'var(--hmg-well)',
              borderColor: 'var(--hmg-border)',
            }}
          >
            {['2d', '3d'].map((opt) => {
              const active = renderMode === opt
              return (
                <button
                  key={opt}
                  type="button"
                  onClick={() => handleModeChange(opt)}
                  onMouseEnter={
                    opt === '3d'
                      ? () => {
                          loadTopology3D()
                        }
                      : undefined
                  }
                  onFocus={
                    opt === '3d'
                      ? () => {
                          loadTopology3D()
                        }
                      : undefined
                  }
                  className="px-2 py-0.5 text-[11px] font-mono-tech uppercase rounded transition-colors"
                  style={{
                    backgroundColor: active
                      ? 'var(--hmg-cta-bg)'
                      : 'transparent',
                    color: active
                      ? 'var(--hmg-cta-fg)'
                      : 'var(--hmg-text-secondary)',
                  }}
                >
                  {opt}
                </button>
              )
            })}
          </div>
        </div>
      </div>

      {/* Inline Barrier Popover */}
      {barrierOpen && model.barrier.active && (
        <div
          role="region"
          aria-label={isOwner ? 'Currently blocked devices' : 'Enforced blocked IPs'}
          className="px-4 py-3 border-b flex flex-wrap items-center justify-between gap-3"
          style={{
            backgroundColor: 'var(--hmg-well)',
            borderColor: 'var(--hmg-danger)',
          }}
        >
          <div className="space-y-1.5 flex-1 min-w-[220px]">
            <div
              className="text-xs font-semibold"
              style={{ color: 'var(--hmg-danger)' }}
            >
              {isOwner
                ? `Currently blocked (${model.barrier.count})`
                : `Active nftables DROP entries (${model.barrier.count})`}
            </div>
            <div className="flex flex-wrap gap-2">
              {model.barrier.enforcedIps.map((ip) => {
                const host = model.hosts.find((h) => h.ip === ip)
                const label = isOwner
                  ? host?.ownerName || 'Unrecognized Office Device'
                  : ip
                return (
                  <div
                    key={ip}
                    className="inline-flex items-center gap-2 px-2.5 py-1 rounded border text-xs"
                    style={{
                      backgroundColor: 'var(--hmg-surface)',
                      borderColor: 'var(--hmg-border)',
                    }}
                  >
                    <span className={isOwner ? 'font-medium' : 'font-mono-tech'}>
                      {label}
                    </span>
                    <button
                      type="button"
                      onClick={() => onReleaseIp?.(ip)}
                      className="px-2 py-0.5 rounded border text-[11px] font-medium"
                      style={{
                        borderColor: 'var(--hmg-border-strong)',
                        color: 'var(--hmg-text-primary)',
                      }}
                    >
                      {isOwner ? 'Unblock' : 'Release'}
                    </button>
                  </div>
                )
              })}
            </div>
          </div>

          <button
            type="button"
            aria-label="Close barrier popover"
            onClick={() => setBarrierOpen(false)}
            className="h-7 w-7 rounded border flex items-center justify-center shrink-0"
            style={{
              borderColor: 'var(--hmg-border)',
              color: 'var(--hmg-text-secondary)',
            }}
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* 2D Default / Lazy 3D with WebGL Fallback */}
      {renderMode === '3d' ? (
        <WebGLErrorBoundary
          fallback={fallback2D}
          onFallback={() => handleModeChange('2d')}
        >
          <Suspense
            fallback={
              <div
                className="h-[460px] flex items-center justify-center text-xs font-mono-tech"
                style={{ color: 'var(--hmg-text-muted)' }}
              >
                Loading 3D topology...
              </div>
            }
          >
            <LazyTopology3D
              model={model}
              mode={mode}
              selectedIp={selectedIp}
              selectedProtocol={selectedProtocol}
              replayState={effectiveReplay}
              cameraMode={cameraMode}
              onCameraModeChange={setCameraMode}
              resetTrigger={resetTrigger}
              onSelectIp={handleSelectIp}
              onSelectProtocol={handleSelectProtocol}
              onToggleBarrier={() => setBarrierOpen((open) => !open)}
            />
          </Suspense>
        </WebGLErrorBoundary>
      ) : (
        fallback2D
      )}
    </section>
  )
}
