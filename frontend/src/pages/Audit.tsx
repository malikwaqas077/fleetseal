import { useQuery } from '@tanstack/react-query'
import { api } from '../api/client'
import { ErrorBox, Good, PageHead, Spinner } from '../components/ui'
import { day } from '../lib/format'

export function AuditPage() {
  const { data, error } = useQuery({ queryKey: ['audit'], queryFn: api.audit })
  if (!data) return error ? <ErrorBox error={error} /> : <Spinner />
  return (
    <>
      <PageHead title="Log">Who did what, and when. Each entry carries a fingerprint of the one before it, so a later edit shows.</PageHead>
      <div className="mb-3 max-w-xl">{data.broken === null ? <Good>The chain is complete. No entry has been changed.</Good> : <ErrorBox error={`Entry ${data.broken} was changed after it was written.`} />}</div>
      <div className="card overflow-x-auto" tabIndex={0} role="region" aria-label="Log"><table className="w-full" data-testid="audit"><thead><tr className="border-b border-line"><th className="th">Date</th><th className="th">Who</th><th className="th">Action</th><th className="th">Details</th><th className="th">Fingerprint</th></tr></thead>
        <tbody className="divide-y divide-line">{data.rows.map((r) => <tr key={r.id}><td className="td whitespace-nowrap">{day(r.at)}</td><td className="td whitespace-nowrap">{r.actor}</td><td className="td">{r.action}</td><td className="td text-ink-soft">{Object.entries(r.detail).filter(([k]) => k !== 'sha256').map(([k, v]) => `${k.replaceAll('_', ' ')}: ${v}`).join(', ')}</td><td className="td font-mono text-xs">{r.hash.slice(0, 12)}</td></tr>)}</tbody></table></div>
    </>
  )
}
