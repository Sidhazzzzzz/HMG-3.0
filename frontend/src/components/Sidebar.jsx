import { memo } from 'react'
import {
  Activity,
  FileCheck2,
  LayoutDashboard,
  Settings,
  ShieldBan,
  ShieldCheck,
  TerminalSquare,
} from 'lucide-react'

const OWNER_ITEMS = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'blocked', label: 'Blocked Devices', icon: ShieldBan },
]

const ANALYST_ITEMS = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'incidents', label: 'Incidents', icon: Activity },
  { id: 'firewall', label: 'Kernel nftables', icon: TerminalSquare },
  { id: 'audit', label: 'Audit Ledger', icon: FileCheck2 },
  { id: 'settings', label: 'Settings', icon: Settings },
]

function Sidebar({
  role,
  activeView,
  section,
  collapsed,
  onSelectSection,
  blockedCount = 0,
  incidentCount = 0,
}) {
  const showOwnerNav = role !== 'analyst' || activeView === 'owner'
  const items = showOwnerNav ? OWNER_ITEMS : ANALYST_ITEMS

  return (
    <aside
      aria-label="Primary navigation"
      className={`shrink-0 border-r flex flex-col transition-all duration-150 overflow-hidden ${
        collapsed ? 'w-0 border-r-0 opacity-0 pointer-events-none' : 'w-60 opacity-100'
      }`}
      style={{
        backgroundColor: 'var(--hmg-surface)',
        borderColor: 'var(--hmg-border)',
      }}
    >
      {/* Brand header aligned to 48px */}
      <div
        className="h-12 px-4 border-b flex items-center justify-between shrink-0"
        style={{ borderColor: 'var(--hmg-border)' }}
      >
        <div className="flex items-center gap-2 min-w-0">
          <ShieldCheck
            className="w-4 h-4 shrink-0"
            style={{ color: 'var(--hmg-safe)' }}
            strokeWidth={1.75}
          />
          <span className="text-sm font-semibold tracking-tight truncate">
            HMG Gateway
          </span>
        </div>
        <span
          className="font-mono-tech text-[10px] px-1.5 py-0.5 rounded border shrink-0"
          style={{
            borderColor: 'var(--hmg-border)',
            color: 'var(--hmg-text-muted)',
            backgroundColor: 'var(--hmg-well)',
          }}
        >
          v3.0
        </span>
      </div>

      {/* Navigation */}
      <nav className="flex-1 overflow-y-auto p-2.5 space-y-0.5">
        <div
          className="px-2.5 pb-1.5 pt-1 text-[10px] font-mono-tech uppercase tracking-wider"
          style={{ color: 'var(--hmg-text-muted)' }}
        >
          {showOwnerNav ? 'Clinic Protection' : 'SOC Console'}
        </div>

        {items.map((item) => {
          const Icon = item.icon
          const active = section === item.id
          const badge =
            item.id === 'blocked'
              ? blockedCount
              : item.id === 'incidents'
                ? incidentCount
                : null

          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onSelectSection(item.id)}
              className="w-full h-8 px-2.5 rounded text-xs font-medium flex items-center justify-between gap-2 transition-colors"
              style={{
                backgroundColor: active ? 'var(--hmg-cta-bg)' : 'transparent',
                color: active ? 'var(--hmg-cta-fg)' : 'var(--hmg-text-secondary)',
              }}
            >
              <span className="flex items-center gap-2 min-w-0">
                <Icon className="w-3.5 h-3.5 shrink-0" strokeWidth={1.75} />
                <span className="truncate">{item.label}</span>
              </span>
              {badge !== null && badge > 0 && (
                <span
                  className="font-mono-tech text-[10px] px-1.5 py-0.2 rounded border"
                  style={{
                    borderColor: active
                      ? 'transparent'
                      : 'var(--hmg-border)',
                    color: active
                      ? 'var(--hmg-cta-fg)'
                      : 'var(--hmg-text-muted)',
                  }}
                >
                  {badge}
                </span>
              )}
            </button>
          )
        })}
      </nav>
    </aside>
  )
}

export default memo(Sidebar)
