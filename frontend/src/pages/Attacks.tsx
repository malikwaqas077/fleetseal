import { useQuery, useQueryClient } from '@tanstack/react-query'
import clsx from 'clsx'
import { ShieldCheck, ShieldX, Swords } from 'lucide-react'
import { useState } from 'react'
import { api } from '../api/client'
import type { AttackResult } from '../api/types'
import { Chip, ErrorBox, PageHead, Spinner } from '../components/ui'

export function AttacksPage() {
  const { data, error } = useQuery({ queryKey: ['attacks'], queryFn: api.attacks })
  const qc = useQueryClient()
  const results = useQuery<Record<string, AttackResult>>({ queryKey: ['me', 'attack-results'], queryFn: () => ({}), staleTime: Infinity }).data ?? {}
  const [busy, setBusy] = useState<string | null>(null)
  const [failed, setFailed] = useState<unknown>(null)
  if (!data) return error ? <ErrorBox error={error} /> : <Spinner />
  const run = async (ids: string[]) => {
    setFailed(null)
    try { for (const id of ids) { setBusy(id); const r = await api.attack(id); qc.setQueryData<Record<string, AttackResult>>(['me', 'attack-results'], (o) => ({ ...o, [id]: r })) } } catch (e) { setFailed(e) } finally { setBusy(null) }
  }
  const done = Object.values(results), through = done.filter((r) => !r.stopped).length
  return (
    <>
      <PageHead title="Attack lab" action={<button className="btn-primary" disabled={Boolean(busy)} onClick={() => run(data.map((a) => a.id))}><Swords size={15} aria-hidden /> Run all {data.length}</button>}>Each attack runs against a copy of a sample train with the same code that protects the fleet. Two of them get through, and the page says why.</PageHead>
      {done.length > 0 && <p className="mb-3 text-sm" data-testid="score" role="status"><b>{done.length - through} stopped</b>, <b>{through} got through</b>.</p>}
      <ErrorBox error={failed} />
      <ul className="grid lg:grid-cols-2 gap-3">
        {data.map((a) => {
          const r = results[a.id]
          return (
            <li key={a.id} className={clsx('card p-4 border-l-4', !r ? 'border-l-line' : r.stopped ? 'border-l-good' : 'border-l-danger')} data-testid={a.id}>
              <div className="flex gap-3 items-start"><div className="grow"><h2 className="font-semibold text-[15px]">{a.title}</h2><p className="text-sm text-ink-soft">{a.about}</p></div><button className="btn-ghost shrink-0" aria-label={`Run: ${a.title}`} disabled={Boolean(busy)} onClick={() => run([a.id])}>{busy === a.id ? 'Running' : r ? 'Again' : 'Run'}</button></div>
              {r && <div className="mt-3 text-sm flex gap-2">{r.stopped ? <ShieldCheck size={18} className="text-good shrink-0" aria-hidden /> : <ShieldX size={18} className="text-danger shrink-0" aria-hidden />}<div className="min-w-0"><div className="flex flex-wrap gap-2 items-center"><b>{r.stopped ? 'Stopped' : 'Got through'}</b>{r.check && <Chip tone="good">{r.check}</Chip>}</div><p className="break-words mt-0.5">{r.text}</p>
                {!r.stopped && a.id === 'two_keys' && <p className="mt-1">The safety software is still protected, but the security area is not. Keep the keys in separate hardware, and replace one on the Releases page. Then run this again.</p>}
                {!r.stopped && a.id === 'short_freeze' && <p className="mt-1">A shorter limit would catch this sooner, but it adds no safety for trains that are simply away. This is a choice to agree with operations.</p>}</div></div>}
            </li>
          )
        })}
      </ul>
    </>
  )
}
