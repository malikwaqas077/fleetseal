import { useQuery } from '@tanstack/react-query'
import clsx from 'clsx'
import { useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { api } from '../api/client'
import type { DeviceFull } from '../api/types'
import { Clock } from '../components/Clock'
import { Chip, ErrorBox, Good, PageHead, Section, Spinner } from '../components/ui'
import { day, many, PRODUCT, short } from '../lib/format'
import { useCan, useChange } from '../lib/session'
import { StateChip } from './Fleet'

function Actions({ d }: { d: DeviceFull }) {
  const [reason, setReason] = useState('')
  const revoke = useChange((r: string) => api.revoke(d.id, r))
  const recover = useChange(() => api.recover(d.id))
  const mayRevoke = useCan('certificates.revoke'), mayRecover = useCan('certificates.recover')
  if (d.status === 'locked out') return (
    <div className="space-y-2">
      <button className="btn-primary" disabled={!mayRecover || recover.isPending || Boolean(recover.data)} onClick={() => recover.mutate(undefined)}>Approve a one-time code</button>
      {!mayRecover && <p className="text-xs text-ink-soft">Fleet operations can do this.</p>}
      {recover.data && <Good>Code <b className="font-mono">{recover.data.code}</b>. It works once. The office keeps only a fingerprint of it. In this demo it is typed in on the train for you.</Good>}
      <ErrorBox error={recover.error} />
    </div>
  )
  if (d.state !== 'ok' || !mayRevoke) return null
  return (
    <form className="flex flex-wrap gap-2 items-end" onSubmit={(e) => { e.preventDefault(); revoke.mutate(reason) }}>
      <label className="text-sm grow">Reason to cancel<input className="input mt-1" required minLength={3} value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Recorder stolen" /></label>
      <button className="btn-ghost" disabled={revoke.isPending}>Cancel certificate</button><ErrorBox error={revoke.error} />
    </form>
  )
}
function Slot({ name, s }: { name: string; s: DeviceFull['slots']['A'] }) {
  return <div className={clsx('rounded-md border p-3', s?.active ? 'border-brand bg-brand-soft' : 'border-line')}><div className="flex items-center gap-2 text-sm"><b>Slot {name}</b>{s?.active && <Chip tone="good">Running</Chip>}</div><div className="text-lg font-display font-semibold mt-1">{s ? `Version ${s.version}` : 'Empty'}</div><div className="text-xs text-ink-soft font-mono">{s ? s.sha.slice(0, 16) : 'Ready for the next update'}</div></div>
}

export function TrainPage() {
  const { id = '' } = useParams()
  const { data: t, error } = useQuery({ queryKey: ['train', id], queryFn: () => api.train(id) })
  const fleet = useQuery({ queryKey: ['fleet'], queryFn: api.fleet }).data
  if (!t) return error ? <ErrorBox error={error} /> : <Spinner />
  return (
    <>
      <PageHead title={`Train ${t.id}`} action={fleet && <Clock today={fleet.today} />}><Link className="underline" to="/fleet">Back to the fleet</Link>. Its longest silence in the past year was {many(t.longest_gap, 'day')}, so its own certificate life would be {t.own_life} days.</PageHead>
      <div className="grid lg:grid-cols-2 gap-4 items-start">
        {t.devices.map((d) => (
          <Section key={d.id} title={PRODUCT[d.product]} note={`${d.id}, last heard on ${day(d.last)}`} action={<StateChip d={d} />}>
            <div className="space-y-4" data-testid={d.id}>
              {d.note && <p className="text-sm rounded-md bg-panel px-3 py-2">{d.note}</p>}
              <div className="grid grid-cols-2 gap-3"><Slot name="A" s={d.slots.A} /><Slot name="B" s={d.slots.B} /></div>
              {d.safety_sha && <div className="rounded-md border-2 border-dashed border-signal p-3"><div className="flex items-center gap-2 text-sm"><b>Safety area (SIL 2)</b><Chip tone={d.safety_ok ? 'good' : 'danger'}>{d.safety_ok ? 'Unchanged' : 'Changed'}</Chip></div><div className="text-xs text-ink-soft mt-1">Measured fingerprint <span className="font-mono">{d.safety_sha.slice(0, 24)}</span></div></div>}
              <div><h3 className="font-medium text-sm mb-1">Certificates</h3>
                <table className="w-full"><thead><tr><th className="th pl-0!">Serial</th><th className="th">Issued</th><th className="th">Ends</th><th className="th">State</th></tr></thead><tbody className="divide-y divide-line">{d.certs.slice(0, 4).map((c) => <tr key={c.serial}><td className="td pl-0! font-mono text-xs">{c.serial.slice(0, 10)}</td><td className="td">{short(c.issued)}</td><td className="td">{short(c.expires)}</td><td className="td"><Chip tone={c.status === 'current' ? 'good' : c.status === 'revoked' ? 'danger' : 'plain'}>{c.status === 'revoked' ? 'Cancelled' : c.status === 'current' ? 'In use' : 'Replaced'}</Chip></td></tr>)}</tbody></table>
                <details className="mt-1 text-sm"><summary className="cursor-pointer text-brand">Show the real X.509 certificate</summary><pre className="text-[11px] leading-4 bg-panel rounded-md p-2 mt-1 overflow-x-auto" tabIndex={0}>{d.pem}</pre></details>
              </div>
              <Actions d={d} />
              <div><h3 className="font-medium text-sm mb-1">What happened</h3><ul className="text-sm space-y-1.5">{d.events.map((e, i) => <li key={i} className="flex gap-3"><span className="text-ink-soft w-14 shrink-0">{short(e.day)}</span><span className={clsx({ 'text-danger': e.kind === 'bad' || e.kind === 'locked', 'text-good': e.kind === 'good' })}>{e.text}</span></li>)}</ul></div>
            </div>
          </Section>
        ))}
      </div>
    </>
  )
}
