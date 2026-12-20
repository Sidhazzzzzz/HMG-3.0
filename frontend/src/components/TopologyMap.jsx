export default function TopologyMap({ devices = [], firewallRules = [] }) {
  const blockedIps = new Set(
    firewallRules.map((r) => r.ip).filter(Boolean),
  )

  const nodeMap = new Map()
  // Always represent the known lab workstation even before first event.
  nodeMap.set('10.10.10.20', {
    ip: '10.10.10.20',
    label: 'Front Desk PC',
    blocked: blockedIps.has('10.10.10.20'),
  })

  for (const dev of devices) {
    if (!dev.ip_address || dev.ip_address === '10.10.20.50') continue
    const isBlocked =
      blockedIps.has(dev.ip_address) ||
      dev.status === 'quarantined' ||
      dev.quarantine_status === 'auto_quarantined' ||
      dev.quarantine_status === 'quarantined'
    nodeMap.set(dev.ip_address, {
      ip: dev.ip_address,
      label: dev.friendly_name || `Unknown Device (${dev.ip_address})`,
      blocked: isBlocked,
    })
  }

  const lanNodes = Array.from(nodeMap.values()).slice(0, 4)
  const height = Math.max(220, 64 + lanNodes.length * 52)
  const centerY = height / 2
  const anyBlocked = lanNodes.some((n) => n.blocked)

  return (
    <section className="bg-[#101217] border border-[#222631] rounded-lg overflow-hidden">
      <div className="px-4 py-2.5 border-b border-[#222631] flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <h3 className="text-xs font-medium uppercase tracking-wider text-[#8b93a7]">
            2-Zone Microsegmentation Topology
          </h3>
          <span className="font-mono-tech text-[11px] text-[#565e70]">
            10.10.10.0/24 → 10.10.20.50
          </span>
        </div>

        <div className="flex items-center gap-3 font-mono-tech text-[11px]">
          <span className="inline-flex items-center gap-1.5 text-[#22c55e]">
            <span className="w-1.5 h-1.5 rounded-full bg-[#22c55e]" />
            ALLOW
          </span>
          <span className="inline-flex items-center gap-1.5 text-[#ef4444]">
            <span className="w-1.5 h-1.5 rounded-full bg-[#ef4444]" />
            BLOCKED ({firewallRules.length})
          </span>
        </div>
      </div>

      <div className="p-3 overflow-x-auto">
        <svg
          viewBox={`0 0 880 ${height}`}
          className="w-full min-w-[680px] h-auto block"
          role="img"
          aria-label="HMG 2-zone microsegmentation topology"
        >
          {/* Zone Containers */}
          <rect
            x="12"
            y="14"
            width="230"
            height={height - 28}
            rx="6"
            fill="#090a0d"
            stroke="#222631"
          />
          <text
            x="24"
            y="34"
            fill="#8b93a7"
            fontSize="10"
            fontFamily="JetBrains Mono, ui-monospace, monospace"
          >
            LAN ZONE · 10.10.10.0/24
          </text>

          <rect
            x="318"
            y="14"
            width="224"
            height={height - 28}
            rx="6"
            fill="#090a0d"
            stroke="#222631"
          />
          <text
            x="330"
            y="34"
            fill="#8b93a7"
            fontSize="10"
            fontFamily="JetBrains Mono, ui-monospace, monospace"
          >
            HMG GATEWAY · 10.10.10.1
          </text>

          <rect
            x="634"
            y="14"
            width="234"
            height={height - 28}
            rx="6"
            fill="#090a0d"
            stroke="#222631"
          />
          <text
            x="646"
            y="34"
            fill="#8b93a7"
            fontSize="10"
            fontFamily="JetBrains Mono, ui-monospace, monospace"
          >
            PROTECTED ZONE · 10.10.20.0/24
          </text>

          {/* Gateway Decoy Box */}
          <rect
            x="334"
            y={centerY - 62}
            width="192"
            height="124"
            rx="5"
            fill="#101217"
            stroke="#222631"
          />
          <text
            x="430"
            y={centerY - 40}
            textAnchor="middle"
            fill="#edf0f5"
            fontSize="11"
            fontWeight="600"
            fontFamily="IBM Plex Sans, system-ui, sans-serif"
          >
            Deception Sensors (4)
          </text>
          {[
            { label: 'HTTP :8088', y: centerY - 20 },
            { label: 'SSH  :2222', y: centerY - 2 },
            { label: 'SMB  :4450', y: centerY + 16 },
            { label: 'REDIS :6379', y: centerY + 34 },
          ].map((decoy) => (
            <text
              key={decoy.label}
              x="430"
              y={decoy.y}
              textAnchor="middle"
              fill="#8b93a7"
              fontSize="10"
              fontFamily="JetBrains Mono, ui-monospace, monospace"
            >
              {decoy.label}
            </text>
          ))}

          {/* nftables Gate Box */}
          <rect
            x="560"
            y={centerY - 28}
            width="58"
            height="56"
            rx="4"
            fill={anyBlocked ? 'rgba(239,68,68,0.10)' : '#101217'}
            stroke={anyBlocked ? '#ef4444' : '#22c55e'}
          />
          <text
            x="589"
            y={centerY - 6}
            textAnchor="middle"
            fill={anyBlocked ? '#ef4444' : '#22c55e'}
            fontSize="9"
            fontWeight="600"
            fontFamily="JetBrains Mono, ui-monospace, monospace"
          >
            nftables
          </text>
          <text
            x="589"
            y={centerY + 8}
            textAnchor="middle"
            fill="#edf0f5"
            fontSize="9"
            fontFamily="JetBrains Mono, ui-monospace, monospace"
          >
            {firewallRules.length} DROP
          </text>

          {/* Gateway -> Gate -> Protected Server links */}
          <line
            x1="526"
            y1={centerY}
            x2="560"
            y2={centerY}
            stroke={anyBlocked ? '#f59e0b' : '#22c55e'}
            strokeWidth="1.5"
          />
          <line
            x1="618"
            y1={centerY}
            x2="650"
            y2={centerY}
            stroke="#22c55e"
            strokeWidth="1.5"
          />

          {/* Protected Server Node */}
          <rect
            x="650"
            y={centerY - 36}
            width="202"
            height="72"
            rx="5"
            fill="#101217"
            stroke="#22c55e"
            strokeOpacity="0.55"
          />
          <circle cx="668" cy={centerY - 12} r="3.5" fill="#22c55e" />
          <text
            x="678"
            y={centerY - 8}
            fill="#edf0f5"
            fontSize="11.5"
            fontWeight="600"
            fontFamily="IBM Plex Sans, system-ui, sans-serif"
          >
            Clinic Billing Server
          </text>
          <text
            x="668"
            y={centerY + 11}
            fill="#8b93a7"
            fontSize="10"
            fontFamily="JetBrains Mono, ui-monospace, monospace"
          >
            10.10.20.50:8080
          </text>
          <text
            x="668"
            y={centerY + 25}
            fill="#22c55e"
            fontSize="9"
            fontFamily="JetBrains Mono, ui-monospace, monospace"
          >
            PROTECTED · HEARTBEAT OK
          </text>

          {/* LAN Device Nodes + Connectors */}
          {lanNodes.map((node, index) => {
            const spacing = (height - 56) / Math.max(lanNodes.length, 1)
            const y = 46 + spacing * index + spacing / 2
            const stroke = node.blocked ? '#ef4444' : '#22c55e'
            const bg = node.blocked ? 'rgba(239,68,68,0.10)' : '#101217'
            const truncatedLabel =
              node.label.length > 22 ? `${node.label.slice(0, 21)}…` : node.label

            return (
              <g key={node.ip}>
                <path
                  d={`M 226 ${y} C 272 ${y}, 288 ${centerY}, 334 ${centerY}`}
                  fill="none"
                  stroke={stroke}
                  strokeWidth="1.5"
                  strokeDasharray={node.blocked ? '4 3' : undefined}
                />
                <rect
                  x="26"
                  y={y - 20}
                  width="200"
                  height="40"
                  rx="4"
                  fill={bg}
                  stroke={stroke}
                  strokeOpacity={node.blocked ? '0.85' : '0.45'}
                />
                <circle cx="40" cy={y - 5} r="3" fill={stroke} />
                <text
                  x="49"
                  y={y - 2}
                  fill="#edf0f5"
                  fontSize="10.5"
                  fontWeight="500"
                  fontFamily="IBM Plex Sans, system-ui, sans-serif"
                >
                  {truncatedLabel}
                </text>
                <text
                  x="40"
                  y={y + 12}
                  fill={node.blocked ? '#ef4444' : '#8b93a7'}
                  fontSize="9.5"
                  fontFamily="JetBrains Mono, ui-monospace, monospace"
                >
                  {node.ip} · {node.blocked ? 'BLOCKED' : 'ALLOW'}
                </text>
              </g>
            )
          })}
        </svg>
      </div>
    </section>
  )
}
