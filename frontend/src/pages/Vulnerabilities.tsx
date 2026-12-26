import { useMutation, useQuery } from '@tanstack/react-query'
import clsx from 'clsx'
import { Download, FileSearch } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api/client'
import type { Finding, Group, Product } from '../api/types'
import { Chip, ErrorBox, PageHead, save, Section, Spinner } from '../components/ui'
import { chance, day, many, num, PRODUCT } from '../lib/format'
import { useCan, useChange, useMeta } from '../lib/session'

const TONE: Record<Group, 'danger' | 'warn' | 'brand' | 'plain'> = { now: 'danger', next: 'warn', routine: 'brand', wait: 'plain', low: 'plain' }

function Rows({ items, onPick }: { items: Finding[]; onPick?: (f: Finding) => void }) {
  return (
    <div className="overflow-x-auto" tabIndex={0} role="region" aria-label="Vulnerabilities"><table className="w-full min-w-[760px]" data-testid="findings">
      <thead><tr className="border-b border-line"><th className="th">Vulnerability</th><th className="th">Package</th><th className="th">Used in attacks</th><th className="th">Chance in 30 days</th><th className="th">Severity</th><th className="th">Fixed in</th>{onPick && <th className="th"><span className="sr-only">Decision</span></th>}</tr></thead>
      <tbody className="divide-y divide-line">{items.map((f) => (
        <tr key={f.cve + f.package}>
          <td className="td whitespace-nowrap"><a className="text-brand underline" href={`https://osv.dev/vulnerability/DEBIAN-${f.cve}`} target="_blank" rel="noreferrer">{f.cve}</a></td>
          <td className="td">{f.package} <span className="text-ink-soft">{f.version}</span>{f.faces_network && <div className="text-xs text-ink-soft">Faces the network</div>}</td>
          <td className="td">{f.exploited ? <Chip tone="danger">Since {day(f.exploited)}</Chip> : 'Not listed'}</td><td className="td">{chance(f.epss)}</td><td className="td">{f.cvss?.toFixed(1) ?? 'n/a'}</td><td className="td">{f.fixed ?? 'No fix yet'}</td>
          {onPick && <td className="td">{f.decision ? <Chip tone={f.decision.status === 'approved' ? 'good' : f.decision.status === 'waiting' ? 'warn' : 'plain'}>{{ approved: 'Not affected', waiting: 'Waiting for approval', rejected: 'Claim rejected' }[f.decision.status]}</Chip> : <button className="text-sm text-brand underline cursor-pointer whitespace-nowrap" onClick={() => onPick(f)}>Not affected?</button>}</td>}
        </tr>))}</tbody></table></div>
  )
}
function Claim({ product, f, close }: { product: Product; f: Finding; close: () => void }) {
  const meta = useMeta().data!
  const [why, setWhy] = useState('code_not_reachable'), [detail, setDetail] = useState('')
  const send = useChange(api.notAffected, close)
  return (
    <form className="rounded-md bg-brand-soft p-3 mb-3 grid md:grid-cols-[1fr_2fr_auto] gap-3 items-end" onSubmit={(e) => { e.preventDefault(); send.mutate({ product, cve: f.cve, package: f.package, justification: why, detail }) }}>
      <label className="text-sm">Why does {f.cve} not affect us?<select className="input mt-1" value={why} onChange={(e) => setWhy(e.target.value)}>{Object.entries(meta.justifications).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></label>
      <label className="text-sm">What did you check?<input className="input mt-1" required minLength={10} value={detail} onChange={(e) => setDetail(e.target.value)} /></label>
      <div className="flex gap-2"><button className="btn-primary" disabled={send.isPending}>Send for approval</button><button type="button" className="btn-ghost" onClick={close}>Close</button></div>
      <ErrorBox error={send.error} />
    </form>
  )
}
function CheckFile() {
  const run = useMutation({ mutationFn: api.checkFile })
  const meta = useMeta().data
  const r = run.data
  return (
    <Section title="Check any parts list" note="Choose a CycloneDX JSON file for a Debian 12 system, for example from Syft or Trivy. It is checked in memory on this server, then forgotten.">
      <label className="btn-ghost"><FileSearch size={15} aria-hidden /> Choose a file<input type="file" accept=".json,application/json" className="sr-only" onChange={(e) => { const f = e.target.files?.[0]; if (f) run.mutate(f); e.target.value = '' }} /></label>
      <div className="mt-3 space-y-3">{run.isPending && <Spinner label="Checking" />}<ErrorBox error={run.error} />
        {r && <div data-testid="checked"><p className="text-sm mb-2"><b>{r.name}</b>: {many(r.packages, 'Debian package')} and {many(r.total, 'finding')}.{r.other > 0 && ` ${many(r.other, 'other part was', 'other parts were')} not checked, because only Debian packages are covered.`}{r.unmarked > 0 && ' The file does not say which packages face the network, so all of them are treated as if they do.'}</p>
          <div className="flex flex-wrap gap-2 mb-2">{(Object.keys(r.counts) as Group[]).map((g) => <Chip key={g} tone={TONE[g]}>{meta?.groups[g]}: {r.counts[g]}</Chip>)}</div>{r.items.length > 0 && <Rows items={r.items.slice(0, 25)} />}</div>}</div>
    </Section>
  )
}

export function VulnerabilitiesPage() {
  const [product, setProduct] = useState<Product>('video')
  const [group, setGroup] = useState<Group>('now')
  const [pick, setPick] = useState<Finding | null>(null)
  const meta = useMeta().data
  const { data: f, error } = useQuery({ queryKey: ['findings', product, group], queryFn: () => api.findings(product, group), placeholderData: (p) => p })
  const propose = useCan('sbom.propose'), approve = useCan('sbom.approve')
  const decide = useChange((v: { id: number; accept: boolean }) => api.decide(v.id, v.accept))
  if (!f || !meta) return error ? <ErrorBox error={error} /> : <Spinner />
  const total = Object.values(f.counts).reduce((a, b) => a + b, 0)
  return (
    <>
      <PageHead title="Vulnerabilities" action={<><button className="btn-ghost" onClick={() => save(`sbom/${product}/file`)}><Download size={15} aria-hidden /> Parts list</button><button className="btn-ghost" onClick={() => save(`sbom/${product}/vex`)}><Download size={15} aria-hidden /> VEX file</button></>}>A long list helps nobody. This one is sorted by what attackers really use, how likely an attack is, and whether the package faces the network.</PageHead>
      <Section title={`${PRODUCT[product]}, version ${f.version}`} note={`${many(f.packages, 'package')}, ${num(total)} open findings, ${f.counts.now} to act on now.`} className="mb-4"
        action={<div className="flex rounded-md border border-line overflow-hidden" role="group" aria-label="Product">{(['video', 'door'] as const).map((p) => <button key={p} aria-pressed={p === product} className={clsx('px-3 py-1.5 text-sm cursor-pointer', p === product ? 'bg-steel text-white' : 'bg-white hover:bg-panel')} onClick={() => { setProduct(p); setPick(null) }}>{PRODUCT[p]}</button>)}</div>}>
        <div className="grid grid-cols-2 md:grid-cols-5 gap-2 mb-3" data-testid="groups">
          {(Object.keys(meta.groups) as Group[]).map((g) => <button key={g} aria-pressed={g === group} onClick={() => { setGroup(g); setPick(null) }} className={clsx('text-left rounded-md border p-3 cursor-pointer', g === group ? 'border-brand ring-1 ring-brand' : 'border-line hover:bg-floor')}><div className={clsx('text-2xl font-display font-semibold', g === 'now' && f.counts.now > 0 && 'text-danger')}>{f.counts[g]}</div><div className="text-sm">{meta.groups[g]}</div></button>)}
        </div>
        <p className="text-sm text-ink-soft mb-3">{meta.groups[group]}: {meta.rules.find(([g]) => g === group)![1]}</p>
        {pick && <Claim product={product} f={pick} close={() => setPick(null)} />}
        {f.items.length ? <Rows items={f.items} onPick={propose ? setPick : undefined} /> : <p className="text-sm">Nothing here.</p>}
        {f.shown_of > f.items.length && <p className="text-xs text-ink-soft mt-2">The first {f.items.length} of {f.shown_of} are shown. The VEX file has all of them.</p>}
        {f.counts.now + f.counts.next > 0 && <p className="text-sm mt-3"><Link className="btn-primary" to="/releases">Prepare a release</Link></p>}
      </Section>
      {f.waiting.length > 0 && <Section title="Claims waiting for the security lead" className="mb-4"><ul className="divide-y divide-line" data-testid="claims">{f.waiting.map((w) => <li key={w.cve + w.package} className="py-2 flex flex-wrap items-center gap-3 text-sm"><div className="grow"><b>{w.cve}</b> in {w.package}: {meta.justifications[w.decision!.justification].toLowerCase()}. “{w.decision!.detail}” ({w.decision!.proposed_by})</div>{approve ? <><button className="btn-primary" onClick={() => decide.mutate({ id: w.decision!.id, accept: true })}>Approve</button><button className="btn-ghost" onClick={() => decide.mutate({ id: w.decision!.id, accept: false })}>Reject</button></> : <Chip tone="warn">Needs Ravi</Chip>}</li>)}</ul><ErrorBox error={decide.error} /></Section>}
      <CheckFile />
      <p className="text-xs text-ink-soft mt-3">Data: {Object.values(meta.sources).join('. ')}. The 10% and 7.0 limits are my starting points, for the team to change.</p>
    </>
  )
}
