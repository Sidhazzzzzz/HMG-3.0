import { memo, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import * as THREE from 'three'
import { Canvas, useFrame, useThree } from '@react-three/fiber'
import { Edges, Html, Line, OrbitControls } from '@react-three/drei'
import { formatHostPrimaryTitle } from '../topology/buildTopologyModel'

const DEFAULT_CAMERA_POS = [0.2, 7.6, 11.4]
const DEFAULT_TARGET = [0, 0, 0.2]
const BARRIER_POS = [2.15, 0, 0]
const BARRIER_IMPACT_POS = [2.02, 0.25, 0]
const PROTECTED_POS = [4.7, 0, 0]

const PALETTES = {
  dark: {
    background: '#09090b',
    gridMajor: '#27272a',
    gridMinor: '#18181b',
    slab: '#121215',
    slabEdge: '#3f3f46',
    body: '#1c1c21',
    bodyHover: '#27272a',
    plinth: '#18181d',
    neck: '#222229',
    screen: '#0d0f14',
    neutralEdge: '#71717a',
    highlightEdge: '#fafafa',
    linkNeutral: '#52525b',
    safe: '#34d399',
    warn: '#fbbf24',
    danger: '#f87171',
    safeSolid: '#065f46',
    safeBar: '#047857',
    dangerSolid: '#7f1d1d',
    dangerBar: '#991b1b',
    serverBody: '#141d19',
    serverHover: '#192721',
    decoyHitBody: '#241f16',
    decoyReplayBody: '#2f2614',
    threatBody: '#231719',
    ambientIntensity: 0.95,
    directionalIntensity: 0.7,
  },
  light: {
    background: '#f4f4f5',
    gridMajor: '#d4d4d8',
    gridMinor: '#e4e4e7',
    slab: '#e4e4e7',
    slabEdge: '#a1a1aa',
    body: '#ffffff',
    bodyHover: '#f4f4f5',
    plinth: '#f4f4f5',
    neck: '#d4d4d8',
    screen: '#d4d4d8',
    neutralEdge: '#3f3f46',
    highlightEdge: '#09090b',
    linkNeutral: '#71717a',
    safe: '#047857',
    warn: '#b45309',
    danger: '#b91c1c',
    safeSolid: '#d1fae5',
    safeBar: '#047857',
    dangerSolid: '#fee2e2',
    dangerBar: '#b91c1c',
    serverBody: '#ffffff',
    serverHover: '#f4f4f5',
    decoyHitBody: '#fef3c7',
    decoyReplayBody: '#fde68a',
    threatBody: '#fef2f2',
    ambientIntensity: 1.15,
    directionalIntensity: 0.85,
  },
}

const DECOY_PURPOSE = {
  HTTP: 'Simulates an internal clinic admin login portal to catch web probing.',
  SSH: 'Simulates a remote access shell to record login and command activity.',
  SMB: 'Simulates shared office folders to detect lateral share enumeration.',
  REDIS: 'Simulates an internal cache database to detect unauthorized access.',
}

function getDomTheme() {
  if (typeof document === 'undefined') return 'dark'
  return document.documentElement.getAttribute('data-theme') === 'light'
    ? 'light'
    : 'dark'
}

function useActiveTheme(overrideTheme) {
  const [domTheme, setDomTheme] = useState(getDomTheme)

  useEffect(() => {
    if (overrideTheme) return undefined
    const el = document.documentElement
    const observer = new MutationObserver(() => {
      setDomTheme(getDomTheme())
    })
    observer.observe(el, { attributes: true, attributeFilter: ['data-theme'] })
    return () => observer.disconnect()
  }, [overrideTheme])

  return overrideTheme === 'light' || overrideTheme === 'dark'
    ? overrideTheme
    : domTheme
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

/**
 * Smoothly lerps a meshStandardMaterial's color toward targetHex inside useFrame.
 */
function useLerpedMaterialColor(targetHex, reducedMotion) {
  const matRef = useRef(null)
  const targetRef = useRef(new THREE.Color())

  useFrame((_, delta) => {
    if (!matRef.current) return
    targetRef.current.set(targetHex)
    if (reducedMotion) {
      matRef.current.color.copy(targetRef.current)
    } else {
      const alpha = Math.min(1, delta * 8)
      matRef.current.color.lerp(targetRef.current, alpha)
    }
  })

  return matRef
}

/**
 * Smoothly lerps scene.background toward the active theme canvas color.
 */
function ThemeBackgroundMorph({ initialHex, targetHex, reducedMotion }) {
  const bgColorRef = useRef(null)
  const targetRef = useRef(new THREE.Color())

  useFrame((_, delta) => {
    if (!bgColorRef.current) return
    targetRef.current.set(targetHex)
    if (reducedMotion) {
      bgColorRef.current.copy(targetRef.current)
    } else {
      const alpha = Math.min(1, delta * 8)
      bgColorRef.current.lerp(targetRef.current, alpha)
    }
  })

  return <color ref={bgColorRef} attach="background" args={[initialHex]} />
}

function statusHex(status, palette) {
  if (status === 'blocked') return palette.danger
  if (status === 'review' || status === 'ended') return palette.warn
  return palette.safe
}

function statusCssVar(status) {
  if (status === 'blocked') return 'var(--hmg-danger)'
  if (status === 'review' || status === 'ended') return 'var(--hmg-warn)'
  return 'var(--hmg-safe)'
}

function statusBadgeLabel(status, isOwner) {
  if (status === 'blocked') return isOwner ? 'BLOCKED DEVICE' : 'ATTACKER · BLOCKED'
  if (status === 'review') return isOwner ? 'NEEDS REVIEW' : 'THREAT · REVIEW'
  if (status === 'ended') return 'BLOCK ENDED'
  return isOwner ? 'NORMAL' : 'SAFE'
}

function sampleCurvePoints(curve, segments = 28) {
  return curve.getPoints(segments).map((p) => [p.x, p.y, p.z])
}

/**
 * Raised matte architectural zone floor slab with crisp hairline trim.
 */
function ZoneSlab({ x, z = 0, width, depth, label, palette, reducedMotion }) {
  const matRef = useLerpedMaterialColor(palette.slab, reducedMotion)

  return (
    <group position={[x, -0.45, z]}>
      <mesh>
        <boxGeometry args={[width, 0.18, depth]} />
        <meshStandardMaterial
          ref={matRef}
          color={palette.slab}
          roughness={0.95}
          metalness={0.05}
        />
        <Edges scale={1.001} color={palette.slabEdge} />
      </mesh>
      <Html
        position={[0, 0.11, depth / 2 - 0.18]}
        center
        zIndexRange={[5, 0]}
        occlude={false}
        style={{ pointerEvents: 'none' }}
      >
        <div
          className="px-2 py-[2px] rounded border font-mono-tech text-[9px] font-semibold tracking-wider uppercase whitespace-nowrap select-none"
          style={{
            backgroundColor: 'var(--hmg-surface)',
            borderColor: 'var(--hmg-border-strong)',
            color: 'var(--hmg-text-primary)',
          }}
        >
          {label}
        </div>
      </Html>
    </group>
  )
}

/**
 * Procedural LAN Workstation: mini tower + neck stand + angled monitor + optional threat beacon.
 */
function WorkstationNode({
  position,
  edgeColor,
  cssStatusColor,
  palette,
  reducedMotion,
  isThreat = false,
  selected = false,
  hovered = false,
  beaconColor = null,
  rolePill = null,
  label,
  subLabel = null,
  labelYOffset = 1.05,
  onClick,
  onHoverChange,
}) {
  const liftY = hovered ? 0.08 : 0
  const activeEdge =
    hovered || selected ? palette.highlightEdge : edgeColor
  const bodyHex = hovered || selected
    ? palette.bodyHover
    : isThreat
      ? palette.threatBody
      : palette.body
  const bodyMatRef = useLerpedMaterialColor(bodyHex, reducedMotion)
  const towerMatRef = useLerpedMaterialColor(bodyHex, reducedMotion)
  const baseMatRef = useLerpedMaterialColor(bodyHex, reducedMotion)
  const panelMatRef = useLerpedMaterialColor(bodyHex, reducedMotion)
  const plinthMatRef = useLerpedMaterialColor(palette.plinth, reducedMotion)
  const screenMatRef = useLerpedMaterialColor(palette.screen, reducedMotion)

  return (
    <group
      position={[position[0], position[1] + liftY, position[2]]}
      onClick={(e) => {
        if (onClick) {
          e.stopPropagation()
          onClick()
        }
      }}
      onPointerOver={(e) => {
        e.stopPropagation()
        onHoverChange?.(true)
      }}
      onPointerOut={(e) => {
        e.stopPropagation()
        onHoverChange?.(false)
      }}
    >
      {/* Plinth */}
      <mesh position={[0, -0.31, 0]}>
        <boxGeometry args={[1.38, 0.08, 0.88]} />
        <meshStandardMaterial
          ref={plinthMatRef}
          color={palette.plinth}
          roughness={0.92}
          metalness={0.05}
        />
        <Edges scale={1.002} color={activeEdge} />
      </mesh>
      {/* Mini Tower */}
      <mesh position={[-0.38, -0.02, -0.08]}>
        <boxGeometry args={[0.36, 0.52, 0.56]} />
        <meshStandardMaterial
          ref={towerMatRef}
          color={bodyHex}
          roughness={0.9}
          metalness={0.05}
        />
        <Edges scale={1.002} color={activeEdge} />
      </mesh>
      {/* Monitor Base */}
      <mesh position={[0.2, -0.24, 0.05]}>
        <boxGeometry args={[0.42, 0.06, 0.34]} />
        <meshStandardMaterial
          ref={baseMatRef}
          color={bodyHex}
          roughness={0.9}
          metalness={0.05}
        />
        <Edges scale={1.002} color={activeEdge} />
      </mesh>
      {/* Monitor Stand Neck */}
      <mesh position={[0.2, -0.09, -0.02]}>
        <boxGeometry args={[0.09, 0.26, 0.08]} />
        <meshStandardMaterial
          ref={bodyMatRef}
          color={palette.neck}
          roughness={0.9}
          metalness={0.05}
        />
        <Edges scale={1.002} color={activeEdge} />
      </mesh>
      {/* Angled Monitor Panel */}
      <group position={[0.2, 0.14, 0.02]} rotation={[-0.14, -0.25, 0]}>
        <mesh>
          <boxGeometry args={[0.78, 0.48, 0.07]} />
          <meshStandardMaterial
            ref={panelMatRef}
            color={bodyHex}
            roughness={0.85}
            metalness={0.08}
          />
          <Edges scale={1.002} color={activeEdge} />
        </mesh>
        <mesh position={[0, 0, 0.04]}>
          <boxGeometry args={[0.68, 0.38, 0.015]} />
          <meshStandardMaterial
            ref={screenMatRef}
            color={palette.screen}
            roughness={0.6}
            metalness={0.1}
          />
        </mesh>
      </group>
      {/* Threat Status Beacon Bar */}
      {beaconColor && (
        <mesh position={[0, 0.56, 0]}>
          <boxGeometry args={[0.92, 0.09, 0.13]} />
          <meshStandardMaterial color={beaconColor} roughness={0.75} metalness={0.05} />
          <Edges scale={1.002} color={beaconColor} />
        </mesh>
      )}

      {/* Always-visible crisp theme-aware label */}
      <Html
        position={[0, labelYOffset, 0]}
        center
        zIndexRange={[10, 0]}
        occlude={false}
        style={{ pointerEvents: 'none' }}
      >
        <div className="flex flex-col items-center gap-0.5 whitespace-nowrap select-none">
          {rolePill && (
            <div
              className="px-1.5 py-[1px] rounded border font-mono-tech text-[9px] font-bold tracking-wide leading-tight"
              style={{
                backgroundColor: 'var(--hmg-surface)',
                borderColor: cssStatusColor,
                color: cssStatusColor,
              }}
            >
              {rolePill}
            </div>
          )}
          <div
            className="px-2 py-0.5 rounded border inline-flex items-center gap-1.5 text-[10px] font-medium leading-tight"
            style={{
              backgroundColor: 'var(--hmg-surface)',
              borderColor: hovered || selected
                ? 'var(--hmg-text-primary)'
                : 'var(--hmg-border-strong)',
              color: 'var(--hmg-text-primary)',
            }}
          >
            <span
              className="w-1.5 h-1.5 rounded-full shrink-0"
              style={{ backgroundColor: cssStatusColor }}
            />
            <span>{label}</span>
            {subLabel && (
              <span
                className="font-mono-tech text-[9px]"
                style={{ color: 'var(--hmg-text-secondary)' }}
              >
                · {subLabel}
              </span>
            )}
          </div>
        </div>
      </Html>
    </group>
  )
}

/**
 * Procedural Decoy Trap: stacked cylindrical mini server column.
 */
function DecoyColumnNode({
  position,
  edgeColor,
  palette,
  reducedMotion,
  selected = false,
  hovered = false,
  replayActive = false,
  hasHits = false,
  label,
  dotCssColor,
  onClick,
  onHoverChange,
}) {
  const liftY = hovered ? 0.08 : 0
  const activeEdge =
    hovered || selected
      ? palette.highlightEdge
      : replayActive
        ? palette.warn
        : edgeColor
  const tierHex = replayActive
    ? palette.decoyReplayBody
    : hasHits
      ? palette.decoyHitBody
      : palette.body
  const plinthRef = useLerpedMaterialColor(palette.plinth, reducedMotion)
  const tier1Ref = useLerpedMaterialColor(tierHex, reducedMotion)
  const tier2Ref = useLerpedMaterialColor(tierHex, reducedMotion)
  const tier3Ref = useLerpedMaterialColor(tierHex, reducedMotion)

  return (
    <group
      position={[position[0], position[1] + liftY, position[2]]}
      onClick={(e) => {
        if (onClick) {
          e.stopPropagation()
          onClick()
        }
      }}
      onPointerOver={(e) => {
        e.stopPropagation()
        onHoverChange?.(true)
      }}
      onPointerOut={(e) => {
        e.stopPropagation()
        onHoverChange?.(false)
      }}
    >
      <mesh position={[0, -0.3, 0]}>
        <cylinderGeometry args={[0.56, 0.62, 0.12, 16]} />
        <meshStandardMaterial
          ref={plinthRef}
          color={palette.plinth}
          roughness={0.92}
          metalness={0.05}
        />
        <Edges scale={1.002} color={activeEdge} />
      </mesh>
      <mesh position={[0, -0.1, 0]}>
        <cylinderGeometry args={[0.42, 0.44, 0.24, 14]} />
        <meshStandardMaterial
          ref={tier1Ref}
          color={tierHex}
          roughness={0.88}
          metalness={0.06}
        />
        <Edges scale={1.002} color={activeEdge} />
      </mesh>
      <mesh position={[0, 0.18, 0]}>
        <cylinderGeometry args={[0.38, 0.4, 0.24, 14]} />
        <meshStandardMaterial
          ref={tier2Ref}
          color={tierHex}
          roughness={0.88}
          metalness={0.06}
        />
        <Edges scale={1.002} color={activeEdge} />
      </mesh>
      <mesh position={[0, 0.44, 0]}>
        <cylinderGeometry args={[0.34, 0.36, 0.18, 14]} />
        <meshStandardMaterial
          ref={tier3Ref}
          color={tierHex}
          roughness={0.85}
          metalness={0.08}
        />
        <Edges scale={1.002} color={activeEdge} />
      </mesh>
      <Html
        position={[0, 0.88, 0]}
        center
        zIndexRange={[10, 0]}
        occlude={false}
        style={{ pointerEvents: 'none' }}
      >
        <div
          className="px-2 py-0.5 rounded border inline-flex items-center gap-1.5 text-[10px] font-medium whitespace-nowrap leading-tight select-none"
          style={{
            backgroundColor: 'var(--hmg-surface)',
            borderColor:
              hovered || selected
                ? 'var(--hmg-text-primary)'
                : replayActive
                  ? 'var(--hmg-warn)'
                  : 'var(--hmg-border-strong)',
            color: 'var(--hmg-text-primary)',
          }}
        >
          <span
            className="w-1.5 h-1.5 rounded-full shrink-0"
            style={{ backgroundColor: dotCssColor }}
          />
          <span>{label}</span>
        </div>
      </Html>
    </group>
  )
}

/**
 * Fortified Dual-Blade Billing Server Rack + pedestal ring on Protected Zone slab.
 */
function ProtectedServerRack({
  position,
  hovered,
  label,
  palette,
  reducedMotion,
  onHoverChange,
}) {
  const liftY = hovered ? 0.08 : 0
  const edge = hovered ? palette.highlightEdge : palette.safe
  const bodyHex = hovered ? palette.serverHover : palette.serverBody
  const pedestalRef = useLerpedMaterialColor(palette.plinth, reducedMotion)
  const leftRef = useLerpedMaterialColor(bodyHex, reducedMotion)
  const rightRef = useLerpedMaterialColor(bodyHex, reducedMotion)
  const topRef = useLerpedMaterialColor(bodyHex, reducedMotion)

  return (
    <group
      position={[position[0], position[1] + liftY, position[2]]}
      onPointerOver={(e) => {
        e.stopPropagation()
        onHoverChange?.(true)
      }}
      onPointerOut={(e) => {
        e.stopPropagation()
        onHoverChange?.(false)
      }}
    >
      <mesh position={[0, -0.34, 0]} rotation={[-Math.PI / 2, 0, 0]}>
        <ringGeometry args={[0.92, 1.06, 28]} />
        <meshStandardMaterial
          color={palette.safe}
          roughness={0.8}
          metalness={0.05}
          side={THREE.DoubleSide}
        />
      </mesh>
      <mesh position={[0, -0.28, 0]}>
        <boxGeometry args={[1.56, 0.14, 1.12]} />
        <meshStandardMaterial
          ref={pedestalRef}
          color={palette.plinth}
          roughness={0.92}
          metalness={0.05}
        />
        <Edges scale={1.002} color={edge} />
      </mesh>
      <mesh position={[-0.36, 0.42, 0]}>
        <boxGeometry args={[0.62, 1.26, 0.78]} />
        <meshStandardMaterial
          ref={leftRef}
          color={bodyHex}
          roughness={0.88}
          metalness={0.08}
        />
        <Edges scale={1.002} color={edge} />
      </mesh>
      <mesh position={[0.36, 0.42, 0]}>
        <boxGeometry args={[0.62, 1.26, 0.78]} />
        <meshStandardMaterial
          ref={rightRef}
          color={bodyHex}
          roughness={0.88}
          metalness={0.08}
        />
        <Edges scale={1.002} color={edge} />
      </mesh>
      <mesh position={[0, 1.12, 0]}>
        <boxGeometry args={[1.42, 0.14, 0.84]} />
        <meshStandardMaterial
          ref={topRef}
          color={bodyHex}
          roughness={0.86}
          metalness={0.08}
        />
        <Edges scale={1.002} color={edge} />
      </mesh>
      <Html
        position={[0, 1.54, 0]}
        center
        zIndexRange={[10, 0]}
        occlude={false}
        style={{ pointerEvents: 'none' }}
      >
        <div
          className="px-2 py-0.5 rounded border inline-flex items-center gap-1.5 text-[10px] font-medium whitespace-nowrap leading-tight select-none"
          style={{
            backgroundColor: 'var(--hmg-surface)',
            borderColor: hovered ? 'var(--hmg-text-primary)' : 'var(--hmg-safe)',
            color: 'var(--hmg-text-primary)',
          }}
        >
          <span
            className="w-1.5 h-1.5 rounded-full shrink-0"
            style={{ backgroundColor: 'var(--hmg-safe)' }}
          />
          <span>{label}</span>
        </div>
      </Html>
    </group>
  )
}

/**
 * Architectural Slotted Enforcement Barrier Wall (no glowing haze).
 */
function SlottedBarrierWall({
  position,
  depth,
  active,
  hovered,
  label,
  palette,
  reducedMotion,
  onClick,
  onHoverChange,
}) {
  const height = 2.05
  const slatCount = 7
  const railHex = active ? palette.dangerSolid : palette.safeSolid
  const slatHex = active ? palette.dangerBar : palette.safeBar
  const edge = hovered
    ? palette.highlightEdge
    : active
      ? palette.danger
      : palette.safe
  const bottomRailRef = useLerpedMaterialColor(railHex, reducedMotion)
  const topRailRef = useLerpedMaterialColor(railHex, reducedMotion)

  const slats = useMemo(() => {
    const startZ = -depth / 2 + 0.35
    const step = (depth - 0.7) / Math.max(1, slatCount - 1)
    return Array.from({ length: slatCount }, (_, i) => startZ + i * step)
  }, [depth])

  const cssAccent = active ? 'var(--hmg-danger)' : 'var(--hmg-safe)'

  return (
    <group
      position={[position[0], position[1] + (hovered ? 0.06 : 0), position[2]]}
      onClick={(e) => {
        if (active && onClick) {
          e.stopPropagation()
          onClick()
        }
      }}
      onPointerOver={(e) => {
        e.stopPropagation()
        onHoverChange?.(true)
      }}
      onPointerOut={(e) => {
        e.stopPropagation()
        onHoverChange?.(false)
      }}
    >
      <mesh position={[0, -0.28, 0]}>
        <boxGeometry args={[0.24, 0.16, depth]} />
        <meshStandardMaterial
          ref={bottomRailRef}
          color={railHex}
          roughness={0.9}
          metalness={0.05}
        />
        <Edges scale={1.002} color={edge} />
      </mesh>
      <mesh position={[0, height - 0.32, 0]}>
        <boxGeometry args={[0.24, 0.16, depth]} />
        <meshStandardMaterial
          ref={topRailRef}
          color={railHex}
          roughness={0.9}
          metalness={0.05}
        />
        <Edges scale={1.002} color={edge} />
      </mesh>
      {slats.map((sz) => (
        <mesh key={sz} position={[0, (height - 0.6) / 2, sz]}>
          <boxGeometry args={[0.14, height - 0.14, 0.18]} />
          <meshStandardMaterial
            color={slatHex}
            roughness={0.88}
            metalness={0.05}
            transparent
            opacity={active ? 0.92 : 0.5}
          />
          <Edges scale={1.002} color={edge} />
        </mesh>
      ))}
      <Html
        position={[0, height - 0.02, 0]}
        center
        zIndexRange={[10, 0]}
        occlude={false}
        style={{ pointerEvents: 'none' }}
      >
        <div
          className="px-2 py-0.5 rounded border whitespace-nowrap inline-flex items-center gap-1.5 font-mono-tech text-[10px] font-semibold leading-tight select-none"
          style={{
            backgroundColor: 'var(--hmg-surface)',
            borderColor: cssAccent,
            color: cssAccent,
          }}
        >
          <span
            className="w-1.5 h-1.5 rounded-full shrink-0"
            style={{ backgroundColor: cssAccent }}
          />
          <span>{label}</span>
        </div>
      </Html>
    </group>
  )
}

function ImpactCrossMark({ position, color }) {
  return (
    <group position={position} rotation={[0, Math.PI / 2, 0]}>
      <mesh rotation={[0, 0, Math.PI / 4]}>
        <boxGeometry args={[0.42, 0.075, 0.075]} />
        <meshStandardMaterial color={color} roughness={0.7} metalness={0.05} />
      </mesh>
      <mesh rotation={[0, 0, -Math.PI / 4]}>
        <boxGeometry args={[0.42, 0.075, 0.075]} />
        <meshStandardMaterial color={color} roughness={0.7} metalness={0.05} />
      </mesh>
    </group>
  )
}

function SafePacketCapsule({ curve, color, offset = 0, speed = 0.24 }) {
  const ref = useRef(null)
  const tmpPosRef = useRef(new THREE.Vector3())
  const tmpTanRef = useRef(new THREE.Vector3())

  useFrame(({ clock }) => {
    if (!ref.current) return
    const t = (clock.getElapsedTime() * speed + offset) % 1
    curve.getPointAt(t, tmpPosRef.current)
    curve.getTangentAt(t, tmpTanRef.current)
    ref.current.position.copy(tmpPosRef.current)
    ref.current.lookAt(
      tmpPosRef.current.x + tmpTanRef.current.x,
      tmpPosRef.current.y + tmpTanRef.current.y,
      tmpPosRef.current.z + tmpTanRef.current.z,
    )
  })

  return (
    <mesh ref={ref}>
      <boxGeometry args={[0.09, 0.09, 0.22]} />
      <meshStandardMaterial color={color} roughness={0.6} metalness={0.08} />
    </mesh>
  )
}

function ReplayPacketRunner({
  curve,
  color,
  edgeColor,
  replayKey,
  packetPosRef,
}) {
  const capsuleRef = useRef(null)
  const tailGeoRef = useRef(null)
  const progressRef = useRef(0)

  const tmpPosRef = useRef(new THREE.Vector3())
  const tailTmpRef = useRef(new THREE.Vector3())
  const tailCount = 24
  const initialTail = useMemo(() => new Float32Array(tailCount * 3), [])

  useEffect(() => {
    progressRef.current = 0
  }, [replayKey])

  useFrame((_, delta) => {
    // Single clean traversal per replay step (~0.85s), never looping via modulo.
    progressRef.current = Math.min(
      1,
      progressRef.current + Math.min(delta, 0.05) / 0.85,
    )
    const t = progressRef.current
    curve.getPointAt(t, tmpPosRef.current)
    packetPosRef.current.copy(tmpPosRef.current)

    if (capsuleRef.current) {
      capsuleRef.current.position.copy(tmpPosRef.current)
      capsuleRef.current.rotation.y += delta * 2.2
    }

    if (tailGeoRef.current) {
      const posAttr = tailGeoRef.current.getAttribute('position')
      if (posAttr) {
        const startT = Math.max(0, t - 0.18)
        for (let i = 0; i < tailCount; i += 1) {
          const u = startT + ((t - startT) * i) / (tailCount - 1)
          curve.getPointAt(u, tailTmpRef.current)
          posAttr.setXYZ(
            i,
            tailTmpRef.current.x,
            tailTmpRef.current.y,
            tailTmpRef.current.z,
          )
        }
        posAttr.needsUpdate = true
      }
    }
  })

  return (
    <group>
      <line>
        <bufferGeometry ref={tailGeoRef}>
          <bufferAttribute
            attach="attributes-position"
            array={initialTail}
            count={tailCount}
            itemSize={3}
          />
        </bufferGeometry>
        <lineBasicMaterial color={color} />
      </line>
      <mesh ref={capsuleRef}>
        <octahedronGeometry args={[0.16, 0]} />
        <meshStandardMaterial color={color} roughness={0.45} metalness={0.12} />
        <Edges scale={1.04} color={edgeColor} />
      </mesh>
    </group>
  )
}

function CameraController({
  resetTrigger,
  controlsRef,
  isTracking,
  packetPosRef,
  reducedMotion,
}) {
  const { camera } = useThree()
  const firstRunRef = useRef(true)
  const wasTrackingRef = useRef(false)
  const returningRef = useRef(false)
  const defaultCamRef = useRef(new THREE.Vector3(...DEFAULT_CAMERA_POS))
  const defaultTargetRef = useRef(new THREE.Vector3(...DEFAULT_TARGET))
  const chaseCamRef = useRef(new THREE.Vector3())

  useEffect(() => {
    if (firstRunRef.current) {
      firstRunRef.current = false
      return
    }
    returningRef.current = true
  }, [resetTrigger])

  useFrame((_, delta) => {
    if (isTracking) {
      wasTrackingRef.current = true
      returningRef.current = false
      const p = packetPosRef.current
      chaseCamRef.current.set(p.x - 2.4, Math.max(1.8, p.y + 2.2), p.z + 2.6)
      const alpha = reducedMotion ? 1 : Math.min(1, delta * 5.5)
      camera.position.lerp(chaseCamRef.current, alpha)
      if (controlsRef.current) {
        controlsRef.current.target.lerp(p, alpha)
        camera.lookAt(controlsRef.current.target)
      } else {
        camera.lookAt(p)
      }
      return
    }

    if (wasTrackingRef.current) {
      wasTrackingRef.current = false
      returningRef.current = true
    }

    if (returningRef.current) {
      const alpha = reducedMotion ? 1 : Math.min(1, delta * 5.0)
      camera.position.lerp(defaultCamRef.current, alpha)
      if (controlsRef.current) {
        controlsRef.current.target.lerp(defaultTargetRef.current, alpha)
        controlsRef.current.update()
      }
      const camDist = camera.position.distanceTo(defaultCamRef.current)
      const tgtDist = controlsRef.current
        ? controlsRef.current.target.distanceTo(defaultTargetRef.current)
        : 0
      if (camDist < 0.04 && tgtDist < 0.04) {
        camera.position.copy(defaultCamRef.current)
        if (controlsRef.current) {
          controlsRef.current.target.copy(defaultTargetRef.current)
          controlsRef.current.update()
        }
        returningRef.current = false
      }
    }
  })

  return null
}

function SceneContent({
  model,
  mode,
  theme,
  reducedMotion,
  selectedIp,
  selectedProtocol,
  replayState,
  cameraMode,
  onCameraModeChange,
  resetTrigger,
  hoveredItem,
  onHoverItem,
  onSelectIp,
  onSelectProtocol,
  onToggleBarrier,
}) {
  const controlsRef = useRef(null)
  const packetPosRef = useRef(new THREE.Vector3())
  const isOwner = mode === 'owner'
  const palette = PALETTES[theme] || PALETTES.dark

  const hostPositions = useMemo(() => {
    const count = model.hosts.length
    const spacing = 2.05
    const startZ = -((count - 1) * spacing) / 2
    return model.hosts.map((host, idx) => ({
      host,
      pos: [-4.8, 0, startZ + idx * spacing],
      labelYOffset: idx % 2 === 0 ? 1.02 : 1.18,
    }))
  }, [model.hosts])

  const hostPosMap = useMemo(() => {
    const m = new Map()
    for (const { host, pos } of hostPositions) {
      m.set(host.ip, pos)
    }
    return m
  }, [hostPositions])

  const decoyPositions = useMemo(() => {
    const count = model.decoys.length
    const spacing = 2.0
    const startZ = -((count - 1) * spacing) / 2
    return model.decoys.map((decoy, idx) => ({
      decoy,
      pos: [-0.6, 0, startZ + idx * spacing],
    }))
  }, [model.decoys])

  const decoyPosMap = useMemo(() => {
    const m = new Map()
    for (const { decoy, pos } of decoyPositions) {
      m.set(decoy.id, pos)
    }
    return m
  }, [decoyPositions])

  const barrierDepth = Math.max(6.2, (model.decoys.length - 1) * 2.0 + 0.9)
  const bypassZBase = barrierDepth / 2 + 1.25

  const lanDepth = Math.max(4.4, model.hosts.length * 2.05 + 1.3)
  const hubDepth = Math.max(7.6, model.decoys.length * 2.0 + 1.6)

  const barrierHovered = hoveredItem?.kind === 'barrier'
  const protectedHovered = hoveredItem?.kind === 'protected'
  const gridSpan = Math.max(18, model.hosts.length * 2.3 + 6)

  const activeReplayCurve = useMemo(() => {
    if (!replayState) return null
    const startPos = hostPosMap.get(replayState.sourceIp)
    if (!startPos) return null
    const decoyPos =
      (replayState.currentProtocol && decoyPosMap.get(replayState.currentProtocol)) ||
      [-0.6, 0, 0]

    const pts = [
      new THREE.Vector3(startPos[0] + 0.65, 0.22, startPos[2]),
      new THREE.Vector3(
        (startPos[0] + decoyPos[0]) / 2,
        0.36,
        (startPos[2] + decoyPos[2]) / 2,
      ),
      new THREE.Vector3(decoyPos[0], 0.24, decoyPos[2]),
    ]
    if (replayState.isFinalBlocked) {
      pts.push(new THREE.Vector3(0.9, 0.3, decoyPos[2] * 0.4))
      pts.push(
        new THREE.Vector3(
          BARRIER_IMPACT_POS[0],
          BARRIER_IMPACT_POS[1],
          BARRIER_IMPACT_POS[2],
        ),
      )
    }
    return new THREE.CatmullRomCurve3(pts)
  }, [replayState, hostPosMap, decoyPosMap])

  const isTracking =
    cameraMode === 'track' &&
    Boolean(replayState?.playing && activeReplayCurve)

  const [initialBg] = useState(palette.background)

  return (
    <>
      <ThemeBackgroundMorph
        initialHex={initialBg}
        targetHex={palette.background}
        reducedMotion={reducedMotion}
      />
      <ambientLight intensity={palette.ambientIntensity} />
      <directionalLight
        position={[6, 14, 9]}
        intensity={palette.directionalIntensity}
      />

      <gridHelper
        key={`grid-${theme}`}
        args={[gridSpan, Math.round(gridSpan), palette.gridMajor, palette.gridMinor]}
        position={[0, -0.56, 0]}
      />

      {/* 3 Raised Architectural Zone Slabs */}
      <ZoneSlab
        x={-4.8}
        width={2.8}
        depth={lanDepth}
        label={isOwner ? 'CLINIC OFFICE' : 'LAN 10.10.10.0/24'}
        palette={palette}
        reducedMotion={reducedMotion}
      />
      <ZoneSlab
        x={-0.6}
        width={3.1}
        depth={hubDepth}
        label={isOwner ? 'HMG SHIELD' : 'GATEWAY 10.10.10.1'}
        palette={palette}
        reducedMotion={reducedMotion}
      />
      <ZoneSlab
        x={4.7}
        width={2.9}
        depth={4.6}
        label={isOwner ? 'PROTECTED RECORDS' : 'PROTECTED 10.10.20.0/24'}
        palette={palette}
        reducedMotion={reducedMotion}
      />

      <CameraController
        resetTrigger={resetTrigger}
        controlsRef={controlsRef}
        isTracking={isTracking}
        packetPosRef={packetPosRef}
        reducedMotion={reducedMotion}
      />
      <OrbitControls
        ref={controlsRef}
        enabled={!isTracking}
        enableDamping
        dampingFactor={0.08}
        minDistance={5}
        maxDistance={22}
        maxPolarAngle={Math.PI / 2.1}
        onStart={() => {
          if (cameraMode === 'track' && !isTracking) {
            onCameraModeChange?.('overview')
          }
        }}
      />

      {/* LAN Host Nodes + Traffic Lanes */}
      {hostPositions.map(({ host, pos, labelYOffset }, idx) => {
        const edgeColor = statusHex(host.status, palette)
        const cssStatusColor = statusCssVar(host.status)
        const selected = selectedIp === host.ip
        const hovered =
          hoveredItem?.kind === 'host' && hoveredItem.data.ip === host.ip
        const displayTitle = isOwner
          ? host.ownerName
          : formatHostPrimaryTitle(host.friendlyName, host.ip)

        if (host.status === 'safe') {
          const laneZ = bypassZBase + idx * 0.28
          const bypassCurve = new THREE.CatmullRomCurve3([
            new THREE.Vector3(pos[0] + 0.68, 0.08, pos[2]),
            new THREE.Vector3(-2.6, 0.05, laneZ),
            new THREE.Vector3(0.4, 0.05, laneZ),
            new THREE.Vector3(2.8, 0.06, laneZ * 0.72),
            new THREE.Vector3(PROTECTED_POS[0] - 0.85, 0.14, 0.25),
          ])
          const bypassPts = sampleCurvePoints(bypassCurve, 32)
          return (
            <group key={host.ip}>
              <WorkstationNode
                position={pos}
                edgeColor={palette.neutralEdge}
                cssStatusColor={cssStatusColor}
                palette={palette}
                reducedMotion={reducedMotion}
                selected={selected}
                hovered={hovered}
                label={displayTitle}
                subLabel={isOwner ? null : host.ip}
                labelYOffset={labelYOffset}
                onClick={() => onSelectIp?.(host.ip)}
                onHoverChange={(isOver) =>
                  onHoverItem(isOver ? { kind: 'host', data: host } : null)
                }
              />
              <Line
                points={bypassPts}
                color={palette.safe}
                lineWidth={selected || hovered ? 2.4 : 1.6}
              />
              {!reducedMotion && (
                <SafePacketCapsule
                  curve={bypassCurve}
                  color={palette.safe}
                  offset={idx * 0.31}
                />
              )}
            </group>
          )
        }

        const matchedDecoys = (host.protocols || [])
          .map((proto) => ({ id: proto, pos: decoyPosMap.get(proto) }))
          .filter((d) => Boolean(d.pos))
        const targets =
          matchedDecoys.length > 0
            ? matchedDecoys
            : [{ id: 'CENTER', pos: [-0.6, 0, 0] }]

        return (
          <group key={host.ip}>
            <WorkstationNode
              position={pos}
              edgeColor={edgeColor}
              cssStatusColor={cssStatusColor}
              palette={palette}
              reducedMotion={reducedMotion}
              isThreat
              selected={selected}
              hovered={hovered}
              beaconColor={edgeColor}
              rolePill={statusBadgeLabel(host.status, isOwner)}
              label={displayTitle}
              subLabel={isOwner ? null : host.ip}
              labelYOffset={labelYOffset}
              onClick={() => onSelectIp?.(host.ip)}
              onHoverChange={(isOver) =>
                onHoverItem(isOver ? { kind: 'host', data: host } : null)
              }
            />
            {targets.map(({ id, pos: targetPos }) => {
              const legCurve = new THREE.CatmullRomCurve3([
                new THREE.Vector3(pos[0] + 0.65, 0.14, pos[2]),
                new THREE.Vector3(
                  (pos[0] + targetPos[0]) / 2,
                  0.24,
                  (pos[2] + targetPos[2]) / 2,
                ),
                new THREE.Vector3(targetPos[0] - 0.38, 0.14, targetPos[2]),
              ])
              const blockedCurve = host.enforced
                ? new THREE.CatmullRomCurve3([
                    new THREE.Vector3(targetPos[0] + 0.38, 0.14, targetPos[2]),
                    new THREE.Vector3(0.9, 0.22, targetPos[2] * 0.45),
                    new THREE.Vector3(
                      BARRIER_IMPACT_POS[0],
                      BARRIER_IMPACT_POS[1],
                      BARRIER_IMPACT_POS[2],
                    ),
                  ])
                : null

              return (
                <group key={`${host.ip}-${id}`}>
                  <Line
                    points={sampleCurvePoints(legCurve, 20)}
                    color={edgeColor}
                    lineWidth={selected || hovered ? 2.2 : 1.5}
                    dashed={host.status === 'blocked'}
                    dashSize={0.22}
                    gapSize={0.14}
                  />
                  {blockedCurve && (
                    <Line
                      points={sampleCurvePoints(blockedCurve, 18)}
                      color={palette.danger}
                      lineWidth={1.4}
                      dashed
                      dashSize={0.2}
                      gapSize={0.14}
                    />
                  )}
                </group>
              )
            })}
          </group>
        )
      })}

      {/* 4 Stacked Cylindrical Decoy Columns */}
      {decoyPositions.map(({ decoy, pos }) => {
        const selected = selectedProtocol === decoy.id
        const hovered =
          hoveredItem?.kind === 'decoy' && hoveredItem.data.id === decoy.id
        const replayActive = replayState?.currentProtocol === decoy.id
        const hasHits = decoy.hits > 0
        const edgeColor = hasHits ? palette.warn : palette.neutralEdge
        const dotCssColor =
          hasHits || replayActive ? 'var(--hmg-warn)' : 'var(--hmg-text-muted)'

        return (
          <group key={decoy.id}>
            <DecoyColumnNode
              position={pos}
              edgeColor={edgeColor}
              palette={palette}
              reducedMotion={reducedMotion}
              selected={selected}
              hovered={hovered}
              replayActive={replayActive}
              hasHits={hasHits}
              label={isOwner ? decoy.ownerLabel : decoy.label}
              dotCssColor={dotCssColor}
              onClick={() => onSelectProtocol?.(decoy.id)}
              onHoverChange={(isOver) =>
                onHoverItem(isOver ? { kind: 'decoy', data: decoy } : null)
              }
            />
            {!model.barrier.active && (
              <Line
                points={[
                  [pos[0] + 0.42, 0.08, pos[2]],
                  [BARRIER_POS[0] - 0.14, 0.08, pos[2] * 0.65],
                ]}
                color={hovered ? palette.highlightEdge : palette.linkNeutral}
                lineWidth={hovered ? 1.5 : 1}
              />
            )}
          </group>
        )
      })}

      {/* Slotted Enforcement Barrier Wall */}
      <SlottedBarrierWall
        position={BARRIER_POS}
        depth={barrierDepth}
        active={model.barrier.active}
        hovered={barrierHovered}
        palette={palette}
        reducedMotion={reducedMotion}
        label={
          isOwner
            ? model.barrier.active
              ? `Shield · ${model.barrier.count} Blocked`
              : 'Shield Ready'
            : `nftables · ${model.barrier.count} DROP`
        }
        onClick={onToggleBarrier}
        onHoverChange={(isOver) =>
          onHoverItem(isOver ? { kind: 'barrier', data: model.barrier } : null)
        }
      />

      {model.barrier.active && (
        <ImpactCrossMark position={BARRIER_IMPACT_POS} color={palette.danger} />
      )}

      {/* Protected Billing Server Rack */}
      <ProtectedServerRack
        position={PROTECTED_POS}
        hovered={protectedHovered}
        palette={palette}
        reducedMotion={reducedMotion}
        label={isOwner ? model.protectedTarget.ownerName : model.protectedTarget.name}
        onHoverChange={(isOver) =>
          onHoverItem(
            isOver ? { kind: 'protected', data: model.protectedTarget } : null,
          )
        }
      />

      {/* Live Replay Traveling Packet Capsule (single clean 0 -> 1 traversal per step) */}
      {activeReplayCurve && (
        <ReplayPacketRunner
          curve={activeReplayCurve}
          color={replayState.isFinalBlocked ? palette.danger : palette.warn}
          edgeColor={palette.highlightEdge}
          replayKey={`${replayState.incidentId}-${replayState.eventIndex}`}
          packetPosRef={packetPosRef}
        />
      )}
    </>
  )
}

function HoverInspectorHud({ hoveredItem, mode, model, replayState }) {
  const isOwner = mode === 'owner'

  if (!hoveredItem) {
    return (
      <div
        className="pointer-events-none absolute left-3 bottom-3 px-2.5 py-1.5 rounded border text-[11px] font-mono-tech"
        style={{
          backgroundColor: 'var(--hmg-surface)',
          borderColor: replayState ? 'var(--hmg-warn)' : 'var(--hmg-border-strong)',
          color: replayState ? 'var(--hmg-text-primary)' : 'var(--hmg-text-secondary)',
        }}
      >
        {replayState
          ? `Replay Step ${replayState.eventIndex + 1}/${Math.max(1, replayState.stepCount)} · ${replayState.isFinalBlocked ? 'Blocked at barrier' : replayState.currentProtocol || 'Probe'}`
          : 'Hover any node to inspect · Click to filter · Drag to orbit'}
      </div>
    )
  }

  if (hoveredItem.kind === 'host') {
    const host = hoveredItem.data
    const statusColor = statusCssVar(host.status)
    const displayName = isOwner
      ? host.ownerName
      : formatHostPrimaryTitle(host.friendlyName, host.ip)
    const touched =
      host.protocols && host.protocols.length > 0
        ? host.protocols
            .map((proto) => {
              const decoy = model.decoys.find((d) => d.id === proto)
              return isOwner ? decoy?.ownerLabel || proto : proto
            })
            .join(', ')
        : 'None'

    return (
      <div
        className="pointer-events-none absolute left-3 bottom-3 w-72 max-w-[calc(100%-24px)] p-3 rounded border text-xs space-y-1.5"
        style={{
          backgroundColor: 'var(--hmg-surface)',
          borderColor: statusColor,
          color: 'var(--hmg-text-primary)',
        }}
      >
        <div className="flex items-start justify-between gap-2">
          <div className="min-w-0">
            <div className="font-semibold truncate">{displayName}</div>
            {!isOwner && (
              <div
                className="font-mono-tech text-[11px]"
                style={{ color: 'var(--hmg-text-muted)' }}
              >
                {host.ip}
              </div>
            )}
          </div>
          <span
            className="px-1.5 py-0.5 rounded border font-mono-tech text-[9px] font-semibold shrink-0"
            style={{
              backgroundColor: 'var(--hmg-well)',
              borderColor: statusColor,
              color: statusColor,
            }}
          >
            {statusBadgeLabel(host.status, isOwner)}
          </span>
        </div>
        <div
          className="flex items-center justify-between text-[11px] font-mono-tech"
          style={{ color: 'var(--hmg-text-secondary)' }}
        >
          <span>Incidents: {host.incidentCount}</span>
          <span>Events: {host.eventCount}</span>
        </div>
        <div
          className="text-[11px] leading-snug"
          style={{ color: 'var(--hmg-text-secondary)' }}
        >
          <span style={{ color: 'var(--hmg-text-muted)' }}>
            {isOwner ? 'Traps touched: ' : 'Protocols: '}
          </span>
          <span className={isOwner ? '' : 'font-mono-tech'}>{touched}</span>
        </div>
        <div
          className="pt-1 border-t text-[10px] font-mono-tech"
          style={{
            borderColor: 'var(--hmg-border)',
            color: 'var(--hmg-text-muted)',
          }}
        >
          Click to filter incidents
        </div>
      </div>
    )
  }

  if (hoveredItem.kind === 'decoy') {
    const decoy = hoveredItem.data
    return (
      <div
        className="pointer-events-none absolute left-3 bottom-3 w-72 max-w-[calc(100%-24px)] p-3 rounded border text-xs space-y-1.5"
        style={{
          backgroundColor: 'var(--hmg-surface)',
          borderColor:
            decoy.hits > 0 ? 'var(--hmg-warn)' : 'var(--hmg-border-strong)',
          color: 'var(--hmg-text-primary)',
        }}
      >
        <div className="flex items-center justify-between gap-2">
          <div className="font-semibold">
            {isOwner ? decoy.ownerLabel : decoy.label}
          </div>
          <span
            className="px-1.5 py-0.5 rounded border font-mono-tech text-[10px]"
            style={{
              backgroundColor: 'var(--hmg-well)',
              borderColor: 'var(--hmg-border)',
              color:
                decoy.hits > 0
                  ? 'var(--hmg-warn)'
                  : 'var(--hmg-text-secondary)',
            }}
          >
            {decoy.hits} {decoy.hits === 1 ? 'hit' : 'hits'}
          </span>
        </div>
        <p
          className="text-[11px] leading-snug"
          style={{ color: 'var(--hmg-text-secondary)' }}
        >
          {DECOY_PURPOSE[decoy.id] ||
            'Decoy service monitoring unexpected LAN probes.'}
        </p>
        <div
          className="pt-1 border-t text-[10px] font-mono-tech"
          style={{
            borderColor: 'var(--hmg-border)',
            color: 'var(--hmg-text-muted)',
          }}
        >
          Click to filter by protocol
        </div>
      </div>
    )
  }

  if (hoveredItem.kind === 'barrier') {
    const barrier = hoveredItem.data
    return (
      <div
        className="pointer-events-none absolute left-3 bottom-3 w-72 max-w-[calc(100%-24px)] p-3 rounded border text-xs space-y-1.5"
        style={{
          backgroundColor: 'var(--hmg-surface)',
          borderColor: barrier.active ? 'var(--hmg-danger)' : 'var(--hmg-safe)',
          color: 'var(--hmg-text-primary)',
        }}
      >
        <div className="font-semibold">
          {isOwner ? 'HMG Security Shield' : 'nftables Enforcement Gate'}
        </div>
        <div
          className="text-[11px]"
          style={{ color: 'var(--hmg-text-secondary)' }}
        >
          {barrier.active
            ? isOwner
              ? `${barrier.count} ${barrier.count === 1 ? 'device is' : 'devices are'} currently blocked from office records.`
              : `${barrier.count} active DROP ${barrier.count === 1 ? 'entry' : 'entries'} enforced in inet hmg_guard.`
            : isOwner
              ? 'Ready to block suspicious devices automatically.'
              : 'No active DROP entries. Policy standing by.'}
        </div>
        <div
          className="pt-1 border-t text-[10px] font-mono-tech"
          style={{
            borderColor: 'var(--hmg-border)',
            color: 'var(--hmg-text-muted)',
          }}
        >
          {barrier.active
            ? 'Click to inspect & unblock'
            : 'Automatically activates on enforced block'}
        </div>
      </div>
    )
  }

  const target = hoveredItem.data
  return (
    <div
      className="pointer-events-none absolute left-3 bottom-3 w-72 max-w-[calc(100%-24px)] p-3 rounded border text-xs space-y-1.5"
      style={{
        backgroundColor: 'var(--hmg-surface)',
        borderColor: 'var(--hmg-safe)',
        color: 'var(--hmg-text-primary)',
      }}
    >
      <div className="flex items-center justify-between gap-2">
        <div className="font-semibold">
          {isOwner ? target.ownerName : target.name}
        </div>
        <span
          className="px-1.5 py-0.5 rounded border font-mono-tech text-[9px] font-semibold"
          style={{
            backgroundColor: 'var(--hmg-well)',
            borderColor: 'var(--hmg-safe)',
            color: 'var(--hmg-safe)',
          }}
        >
          PROTECTED
        </span>
      </div>
      {!isOwner && (
        <div
          className="font-mono-tech text-[11px]"
          style={{ color: 'var(--hmg-text-secondary)' }}
        >
          {target.ip}:8080
        </div>
      )}
      <div
        className="text-[11px] leading-snug"
        style={{ color: 'var(--hmg-text-secondary)' }}
      >
        {isOwner
          ? 'Isolated zone holding clinic patient and billing records.'
          : 'Isolated protected zone reachable only by unblocked LAN devices.'}
      </div>
    </div>
  )
}

function Topology3D(props) {
  const [hoveredItem, setHoveredItem] = useState(null)
  const theme = useActiveTheme(props.theme)
  const reducedMotion = usePrefersReducedMotion()
  const palette = PALETTES[theme] || PALETTES.dark

  const handleHoverItem = useCallback((item) => {
    setHoveredItem(item)
  }, [])

  useEffect(() => {
    document.body.style.cursor = hoveredItem ? 'pointer' : ''
    return () => {
      document.body.style.cursor = ''
    }
  }, [hoveredItem])

  return (
    <div
      className="h-[460px] w-full relative"
      style={{ backgroundColor: palette.background }}
      data-testid="topology-3d-canvas"
      data-theme-mode={theme}
    >
      <Canvas
        camera={{ position: DEFAULT_CAMERA_POS, fov: 36 }}
        dpr={[1, 1.25]}
        gl={{
          antialias: true,
          powerPreference: 'high-performance',
          stencil: false,
        }}
      >
        <SceneContent
          {...props}
          theme={theme}
          reducedMotion={reducedMotion}
          hoveredItem={hoveredItem}
          onHoverItem={handleHoverItem}
        />
      </Canvas>
      <HoverInspectorHud
        hoveredItem={hoveredItem}
        mode={props.mode}
        model={props.model}
        replayState={props.replayState}
      />
    </div>
  )
}

export default memo(Topology3D)
