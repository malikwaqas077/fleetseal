import { FastForward } from 'lucide-react'
import { api } from '../api/client'
import { day, many } from '../lib/format'
import { useChange } from '../lib/session'
import { ErrorBox } from './ui'

/** Moves the sample fleet's calendar. The certificates, signatures and checks along the way are real. */
export function Clock({ today }: { today: string }) {
  const run = useChange(api.run)
  return (
    <div className="flex flex-col gap-1.5 items-end">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-sm">It is <b data-testid="today">{day(today)}</b></span>
        {[[1, 'Next day'], [7, 'Next week'], [30, 'Next 30 days']].map(([n, l]) => <button key={n} className={n === 7 ? 'btn-primary' : 'btn-ghost'} disabled={run.isPending} onClick={() => run.mutate(n as number)}>{n === 7 && <FastForward size={15} aria-hidden />}{l}</button>)}
      </div>
      <div className="text-xs text-ink-soft h-4" role="status">{run.isPending ? 'Trains are calling in…' : run.data ? `${many(run.data.contacts, 'secure contact')} happened` : ''}</div>
      <ErrorBox error={run.error} />
    </div>
  )
}
