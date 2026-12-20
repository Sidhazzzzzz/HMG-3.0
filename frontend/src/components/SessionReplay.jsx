import { formatUtcTime } from '../api'

function renderEventBody(ev) {
  const details = ev.details || {}

  if (ev.event_type === 'ssh_command') {
    return (
      <div className="mt-2 bg-[#090a0d] border border-[#222631] rounded px-3 py-2 font-mono-tech text-xs space-y-1">
        <div className="text-[#edf0f5]">
          <span className="text-[#565e70]">root@clinic-nas:~# </span>
          <span>{details.command || ''}</span>
        </div>
        <div className="text-[11px] text-[#565e70] flex flex-wrap gap-3">
          {details.username && <span>user={details.username}</span>}
          {details.session_id && <span>session={details.session_id}</span>}
        </div>
      </div>
    )
  }

  if (ev.event_type === 'ssh_login_attempt') {
    return (
      <div className="mt-2 bg-[#090a0d] border border-[#222631] rounded px-3 py-2 font-mono-tech text-xs text-[#8b93a7] flex flex-wrap gap-x-4 gap-y-1">
        <span>
          username=<span className="text-[#edf0f5]">{details.username ?? '—'}</span>
        </span>
        <span>
          password=
          <span className="text-[#f59e0b]">
            {details.password_redacted
              ? `[REDACTED len=${details.password_length ?? '?'}]`
              : details.password ?? '—'}
          </span>
        </span>
        {details.session_id && <span>session={details.session_id}</span>}
      </div>
    )
  }

  if (ev.honeypot_service === 'http_decoy' || ev.event_type?.startsWith('http_')) {
    return (
      <div className="mt-2 bg-[#090a0d] border border-[#222631] rounded px-3 py-2 font-mono-tech text-xs space-y-1.5">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-[#edf0f5] font-medium">
            {details.method || 'GET'} {details.path || '/'}
          </span>
          {details.status_code !== undefined && (
            <span className="text-[#8b93a7]">HTTP {details.status_code}</span>
          )}
        </div>
        {details.user_agent && (
          <div className="text-[11px] text-[#8b93a7] truncate">
            User-Agent: {details.user_agent}
          </div>
        )}
        {details.credentials && (
          <div className="text-[11px] text-[#f59e0b]">
            credentials: {JSON.stringify(details.credentials)}
          </div>
        )}
      </div>
    )
  }

  if (ev.honeypot_service === 'smb_decoy' || ev.event_type === 'smb_probe') {
    const shares = Array.isArray(details.shares) ? details.shares : []
    const strings = Array.isArray(details.extracted_strings)
      ? details.extracted_strings
      : []
    return (
      <div className="mt-2 bg-[#090a0d] border border-[#222631] rounded px-3 py-2 font-mono-tech text-xs space-y-1">
        <div className="text-[#edf0f5]">
          shares:{' '}
          <span className="text-[#f59e0b]">
            {shares.length > 0 ? shares.join(', ') : 'none'}
          </span>
          {details.bytes_received !== undefined && (
            <span className="text-[#565e70] ml-3">
              ({details.bytes_received} bytes)
            </span>
          )}
        </div>
        {strings.length > 0 && (
          <div className="text-[11px] text-[#8b93a7] break-all">
            strings: {strings.slice(0, 6).join(' | ')}
          </div>
        )}
      </div>
    )
  }

  if (ev.honeypot_service === 'redis_decoy' || ev.event_type === 'redis_probe') {
    return (
      <div className="mt-2 bg-[#090a0d] border border-[#222631] rounded px-3 py-2 font-mono-tech text-xs flex flex-wrap gap-x-4 gap-y-1">
        <span className="text-[#edf0f5]">
          cmd=<span className="font-semibold">{details.command || '—'}</span>
        </span>
        {details.username && (
          <span className="text-[#8b93a7]">
            user=<span className="text-[#edf0f5]">{details.username}</span>
          </span>
        )}
        {details.password_redacted && (
          <span className="text-[#f59e0b]">
            password=[REDACTED len={details.password_length ?? '?'}]
          </span>
        )}
        {details.pattern && (
          <span className="text-[#8b93a7]">pattern={details.pattern}</span>
        )}
      </div>
    )
  }

  return (
    <pre className="mt-2 bg-[#090a0d] border border-[#222631] rounded px-3 py-2 font-mono-tech text-[11px] text-[#8b93a7] overflow-x-auto">
      {JSON.stringify(details, null, 2)}
    </pre>
  )
}

export default function SessionReplay({ timeline = [], loading = false }) {
  return (
    <section className="bg-[#101217] border border-[#222631] rounded-lg overflow-hidden">
      <div className="px-4 py-2.5 border-b border-[#222631] flex items-center justify-between">
        <h3 className="text-xs font-medium uppercase tracking-wider text-[#8b93a7]">
          Correlated Session Replay
        </h3>
        <span className="font-mono-tech text-xs text-[#565e70]">
          {timeline.length} {timeline.length === 1 ? 'event' : 'events'}
        </span>
      </div>

      {loading ? (
        <div className="p-4 text-xs text-[#8b93a7]">Loading session timeline...</div>
      ) : timeline.length === 0 ? (
        <div className="p-4 text-xs text-[#565e70]">
          No correlated events recorded for this incident yet.
        </div>
      ) : (
        <div className="divide-y divide-[#222631] max-h-96 overflow-y-auto">
          {timeline.map((ev) => (
            <div key={ev.id} className="px-4 py-3">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono-tech text-[#edf0f5] bg-[#090a0d] border border-[#222631] rounded px-1.5 py-0.5">
                    {ev.honeypot_service}
                  </span>
                  <span className="font-mono-tech text-[#8b93a7]">
                    {ev.event_type}
                  </span>
                  <span className="font-mono-tech text-[11px] text-[#565e70]">
                    {ev.source_ip}
                    {ev.source_port ? `:${ev.source_port}` : ''} → {ev.target_ip}:
                    {ev.target_port}
                  </span>
                </div>
                <span className="font-mono-tech text-[11px] text-[#565e70]">
                  {formatUtcTime(ev.timestamp)}
                </span>
              </div>
              {renderEventBody(ev)}
            </div>
          ))}
        </div>
      )}
    </section>
  )
}
