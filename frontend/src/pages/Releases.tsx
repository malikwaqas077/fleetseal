import { useQuery } from '@tanstack/react-query'
import clsx from 'clsx'
import { Check, Download, KeyRound, ShieldCheck, ShieldX } from 'lucide-react'
import { useState } from 'react'
import { api } from '../api/client'
import type { Group, Product, Release, Releases, Role } from '../api/types'
import { Clock } from '../components/Clock'
import { Chip, ErrorBox, Good, PageHead, save, Section, Spinner } from '../components/ui'
import { day, many, PRODUCT, ROLE, short } from '../lib/format'
import { useCan, useChange, useMe, useMeta } from '../lib/session'

const STATUS: Record<Release['status'], [string, 'good' | 'warn' | 'danger' | 'brand' | 'plain']> = { blocked: ['Blocked', 'danger'], assessment: ['Needs the safety engineer', 'warn'], signing: ['Waiting for signatures', 'warn'], rollout: ['Rolling out', 'brand'], stopped: ['Stopped', 'danger'], complete: ['On every train', 'good'] }

function Prepare() {
  const meta = useMeta().data!
  const can = useCan('release.prepare')
  const [product, setProduct] = useState<Product>('video')
  const [groups, setGroups] = useState<Group[]>(['now'])
  const [extra, setExtra] = useState('none')
  const [note, setNote] = useState('Fix vulnerabilities that attackers use')
  const send = useChange(api.prepare)
  return (
    <Section title="Prepare a release" note="FleetSeal upgrades the affected packages to Debian's fixed versions, builds the image and checks it against the safety boundary.">
      <form className="space-y-3 text-sm" onSubmit={(e) => { e.preventDefault(); send.mutate({ product, groups, extra, note }) }}>
        <label className="block">Product<select className="input mt-1" value={product} onChange={(e) => setProduct(e.target.value as Product)}><option value="video">Video recorder</option><option value="door">Door computer</option></select></label>
        <fieldset><legend className="mb-1">Fix these groups</legend><div className="flex flex-wrap gap-3">{(['now', 'next', 'routine'] as const).map((g) => <label key={g} className="inline-flex items-center gap-1.5"><input type="checkbox" checked={groups.includes(g)} onChange={(e) => setGroups(e.target.checked ? [...groups, g] : groups.filter((x) => x !== g))} /> {meta.groups[g]}</label>)}</div></fieldset>
        <label className="block">To test the checks, add something else<select className="input mt-1" value={extra} onChange={(e) => setExtra(e.target.value)}>{Object.entries(meta.extras).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></label>
        <label className="block">Note<input className="input mt-1" required minLength={3} value={note} onChange={(e) => setNote(e.target.value)} /></label>
        <button className="btn-primary w-full" disabled={!can || send.isPending}>{send.isPending ? 'Building and checking' : 'Prepare release'}</button>
        {!can && <p className="text-xs text-ink-soft">Only the security engineer prepares releases, and that person cannot sign them.</p>}
        <ErrorBox error={send.error} />
      </form>
    </Section>
  )
}
function Rollout({ r }: { r: Release }) {
  if (!r.progress || !r.rollout) return null
  return (
    <div>
      <div className="grid grid-cols-3 gap-2" data-testid="stages">{r.progress.map((p, i) => {
        const open = i <= r.rollout!.ring
        return <div key={i} className={clsx('rounded-md border p-2.5', open ? 'border-brand' : 'border-line')}><div className="text-xs text-ink-soft">Stage {i + 1}{!open && ', not open yet'}</div><div className="font-medium text-sm">{many(p.trains, 'train')}</div><div className="h-2 rounded-sm bg-panel mt-1.5"><div className="h-2 rounded-sm bg-brand" style={{ width: `${(100 * p.done) / p.devices}%` }} /></div><div className="text-xs mt-1">{p.done} of {p.devices} updated</div></div>
      })}</div>
      <ul className="text-sm mt-2 space-y-1">{r.rollout.log.map((l, i) => <li key={i} className="flex gap-3"><span className="text-ink-soft w-14 shrink-0">{short(l.day)}</span>{l.text}</li>)}</ul>
    </div>
  )
}
function Card({ r, holders }: { r: Release; holders: Releases['holders'] }) {
  const me = useMe().data!.user!
  const [text, setText] = useState('')
  const sign = useChange(() => api.sign(r.id)), assess = useChange((ok: boolean) => api.assess(r.id, ok, text)), stop = useChange((why: string) => api.stop(r.id, why))
  const [label, tone] = STATUS[r.status]
  const waiting = holders[me.role] && r.status === 'signing' && !r.signatures[me.role]
  const [bad, note] = [r.impact.route === 'blocked', r.impact.route === 'assessment']
  return (
    <article className="card p-4 space-y-3" data-testid={`${r.product}-v${r.version}`}>
      <div className="flex flex-wrap items-center gap-2"><h3 className="font-semibold">{PRODUCT[r.product]} version {r.version}</h3><Chip tone={tone}>{label}</Chip><span className="text-xs text-ink-soft ml-auto">{r.created_by}, {day(r.created)}</span></div>
      <p className="text-sm">{r.note}. {r.closes.length > 0 && <>Closes <b>{many(r.closes.length, 'vulnerability', 'vulnerabilities')}</b> with {many(r.impact.upgrades.length, 'package upgrade')}. {r.impact.left} stay open.</>}</p>
      {r.impact.upgrades.length > 0 && <details className="text-sm"><summary className="cursor-pointer text-brand">Show package upgrades</summary><ul className="mt-1 space-y-0.5 font-mono text-xs break-all">{r.impact.upgrades.map((u) => <li key={u.package}>{u.package} {u.from} → {u.to}</li>)}</ul></details>}
      <div className={clsx('flex gap-2 rounded-md p-3 text-sm', bad ? 'bg-danger-soft text-danger' : note ? 'bg-warn-soft text-warn' : 'bg-good-soft text-good')} data-testid="impact">{bad ? <ShieldX size={18} className="shrink-0" aria-hidden /> : <ShieldCheck size={18} className="shrink-0" aria-hidden />}<div><b>{bad ? 'Crosses the safety boundary. This cannot go out as a security update.' : note ? 'Close to the safety boundary. The safety engineer must decide.' : 'Stays on the security side of the boundary.'}</b><ul>{r.impact.reasons.map((x) => <li key={x}>{x}</li>)}</ul></div></div>
      {r.assessed_by && <p className="text-sm">Safety engineer {r.assessed_by}: “{r.assessment}”</p>}
      {r.status === 'assessment' && me.can.includes('release.assess') && <div className="flex flex-wrap gap-2 items-end"><label className="text-sm grow">Your finding<input className="input mt-1" value={text} onChange={(e) => setText(e.target.value)} /></label><button className="btn-primary" disabled={text.length < 3} onClick={() => assess.mutate(true)}>Accept</button><button className="btn-ghost" disabled={text.length < 3} onClick={() => assess.mutate(false)}>Do not accept</button></div>}
      {['signing', 'rollout', 'stopped', 'complete'].includes(r.status) && r.version > 1 && <div className="flex flex-wrap gap-2 items-center text-sm">{Object.entries(holders).map(([h, n]) => <span key={h} className={clsx('inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1.5', r.signatures[h as Role] ? 'border-good text-good' : 'border-line text-ink-soft')}>{r.signatures[h as Role] ? <Check size={14} aria-hidden /> : <KeyRound size={14} aria-hidden />} {n}{r.signatures[h as Role] ? ' signed' : ' has not signed'}</span>)}
        {waiting && <button className="btn-primary" disabled={sign.isPending} onClick={() => sign.mutate(undefined)}>Sign with my key</button>}</div>}
      <Rollout r={r} />
      <ErrorBox error={sign.error ?? assess.error ?? stop.error} />
      <div className="flex flex-wrap gap-2">{r.rollout && <button className="btn-ghost" onClick={() => save(`releases/${r.id}/evidence`)}><Download size={15} aria-hidden /> Signed evidence file</button>}
        {['assessment', 'signing', 'rollout'].includes(r.status) && me.can.includes('release.stop') && <button className="btn-ghost text-danger" onClick={() => stop.mutate('Stopped from the Releases page')}>Stop this release</button>}</div>
    </article>
  )
}
function Keys({ data }: { data: Releases }) {
  const me = useMe().data!.user!
  const can = useCan('keys.replace')
  const ask = useChange((h: string) => api.askKey(h, 'The key may have been copied')), ok = useChange(api.confirmKey)
  const open = data.key_changes.find((k) => !k.confirmed_by)
  return (
    <Section title="Release keys" note="Two people each hold one key, and a release needs both. If a key may have been copied, replace it here.">
      <ul className="text-sm divide-y divide-line">{Object.entries(data.holders).map(([h, n]) => <li key={h} className="py-2 flex flex-wrap items-center gap-2"><KeyRound size={15} aria-hidden /><span className="grow">{n}<span className="text-ink-soft">, {ROLE[h].toLowerCase()}</span></span>{can && !open && <button className="btn-ghost" onClick={() => ask.mutate(h)}>Replace {n.split(' ')[0]}'s key</button>}</li>)}</ul>
      {open && <div className="rounded-md bg-warn-soft text-warn text-sm p-3 mt-2"><p>{open.asked_by} asked to replace {data.holders[open.holder]}'s key. A second person must confirm.</p>{can && me.name !== open.asked_by && <button className="btn-primary mt-2" onClick={() => ok.mutate(open.id)}>Confirm the new key</button>}</div>}
      <div className="mt-2 space-y-2">{ok.isSuccess && !open && <Good>Done. Trains follow the change at their next contact. Now try “Steal both release keys” in the attack lab again.</Good>}<ErrorBox error={ask.error ?? ok.error} /></div>
      <p className="text-xs text-ink-soft mt-2">Trust list version {data.list_versions.root}, release list version {data.list_versions.targets}.</p>
    </Section>
  )
}

export function ReleasesPage() {
  const { data, error } = useQuery({ queryKey: ['releases'], queryFn: api.releases })
  const fleet = useQuery({ queryKey: ['fleet'], queryFn: api.fleet }).data
  const meta = useMeta().data
  if (!data || !meta) return error ? <ErrorBox error={error} /> : <Spinner />
  return (
    <>
      <PageHead title="Releases" action={fleet && <Clock today={fleet.today} />}>One person prepares a release and two others sign it. It starts on one train, and any failure stops it for the rest.</PageHead>
      <div className="grid lg:grid-cols-[360px_1fr] gap-4 items-start"><div className="space-y-4"><Prepare /><Keys data={data} /></div><div className="space-y-4">{data.releases.map((r) => <Card key={r.id} r={r} holders={data.holders} />)}</div></div>
    </>
  )
}
