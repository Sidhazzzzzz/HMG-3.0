import { useState } from 'react'
import { ShieldAlert, ShieldCheck } from 'lucide-react'
import { formatUtcTime } from '../api'

function shortHash(hash) {
  if (!hash || hash === 'GENESIS') return hash || '—'
  if (hash.length <= 16) return hash
  return `${hash.slice(0, 10)}…${hash.slice(-6)}`
}

export default function AuditPanel({
  entries = [],
  verifyResult = null,
  verifying = false,
  onVerify,
}) {
  const [expandedId, setExpandedId] = useState(null)

  const isValid = verifyResult?.valid !== false

  return (
    <section className="bg-[#101217] border border-[#222631] rounded-lg overflow-hidden flex flex-col">
      <div className="px-4 py-2.5 border-b border-[#222631] flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <h3 className="text-xs font-medium uppercase tracking-wider text-[#8b93a7]">
            Tamper-Evident Audit Log
          </h3>
          {verifyResult && (
            <span
              className={`inline-flex items-center gap-1 font-mono-tech text-[11px] px-2 py-0.5 rounded ${
                isValid
                  ? 'text-[#22c55e] bg-[rgba(34,197,94,0.10)] border border-[rgba(34,197,94,0.28)]'
                  : 'text-[#ef4444] bg-[rgba(239,68,68,0.10)] border border-[rgba(239,68,68,0.28)]'
              }`}
            >
              {isValid ? (
                <>
                  <ShieldCheck className="w-3 h-3" />
                  <span>Chain Valid ({verifyResult.checked_records})</span>
                </>
              ) : (
                <>
                  <ShieldAlert className="w-3 h-3" />
                  <span>Broken at #{verifyResult.broken_at_id}</span>
                </>
              )}
            </span>
          )}
        </div>

        <button
          type="button"
          onClick={onVerify}
          disabled={verifying}
          className="px-2.5 py-1 text-xs font-medium rounded border border-[#222631] bg-[#090a0d] text-[#edf0f5] hover:bg-[#171a21] transition-colors disabled:opacity-50"
        >
          {verifying ? 'Verifying...' : 'Verify Chain'}
        </button>
      </div>

      {entries.length === 0 ? (
        <div className="p-4 text-xs text-[#565e70]">No audit records yet.</div>
      ) : (
        <div className="divide-y divide-[#222631] max-h-80 overflow-y-auto">
          {entries.map((entry) => {
            const expanded = expandedId === entry.id
            const brokenHere =
              verifyResult &&
              !verifyResult.valid &&
              verifyResult.broken_at_id === entry.id

            return (
              <div
                key={entry.id}
                className={`px-4 py-2.5 transition-colors ${
                  brokenHere
                    ? 'bg-[rgba(239,68,68,0.08)]'
                    : 'hover:bg-[#171a21]'
                }`}
              >
                <button
                  type="button"
                  onClick={() => setExpandedId(expanded ? null : entry.id)}
                  className="w-full text-left flex flex-wrap items-center justify-between gap-2"
                >
                  <div className="flex flex-wrap items-center gap-2 min-w-0">
                    <span className="font-mono-tech text-[11px] text-[#565e70]">
                      #{entry.id}
                    </span>
                    <span className="font-mono-tech text-xs font-medium text-[#edf0f5]">
                      {entry.action}
                    </span>
                    <span className="font-mono-tech text-[11px] text-[#8b93a7] bg-[#090a0d] border border-[#222631] rounded px-1.5 py-0.5">
                      {entry.actor}
                    </span>
                  </div>

                  <div className="flex items-center gap-3">
                    <span
                      className="font-mono-tech text-[11px] text-[#565e70]"
                      title={entry.curr_hash}
                    >
                      {shortHash(entry.curr_hash)}
                    </span>
                    <span className="font-mono-tech text-[11px] text-[#565e70]">
                      {formatUtcTime(entry.timestamp)}
                    </span>
                  </div>
                </button>

                {expanded && (
                  <div className="mt-2 bg-[#090a0d] border border-[#222631] rounded p-2.5 font-mono-tech text-[11px] space-y-1 text-[#8b93a7]">
                    <div className="break-all">
                      <span className="text-[#565e70]">prev_hash: </span>
                      {entry.prev_hash}
                    </div>
                    <div className="break-all">
                      <span className="text-[#565e70]">curr_hash: </span>
                      <span className="text-[#edf0f5]">{entry.curr_hash}</span>
                    </div>
                    <div className="break-all pt-1 border-t border-[#222631]">
                      <span className="text-[#565e70]">payload: </span>
                      {entry.payload_json}
                    </div>
                  </div>
                )}
              </div>
            )
          })}
        </div>
      )}
    </section>
  )
}
