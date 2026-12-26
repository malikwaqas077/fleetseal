import { useQuery } from '@tanstack/react-query'
import { Download } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router-dom'
import { CartesianGrid, LabelList, ResponsiveContainer, Scatter, ScatterChart, Tooltip, XAxis, YAxis } from 'recharts'
import { api } from '../api/client'
import type { Rule } from '../api/types'
import { axis, Chip, ErrorBox, Good, Key, PageHead, save, Section, Spinner } from '../components/ui'
import { many, num } from '../lib/format'
import { useCan, useChange } from '../lib/session'

const COLOUR = { own: '#0f8a75', late: '#c2571a', early: '#5b6fc7' }
const NAME = { own: "Each train's own life", late: 'Same life for all, renew late', early: 'Same life for all, renew early' }

function Tip({ active, payload }: { active?: boolean; payload?: { payload: Rule }[] }) {
  if (!active || !payload?.length) return null
  const r = payload[0].payload
  return <div className="card p-2 text-xs"><b>{r.rule}</b><br />{many(r.locked, 'lockout')} on {many(r.trains_locked, 'train')}<br />Average life {r.mean_life} days<br />{num(r.issued)} certificates issued</div>
}

export function CertificatesPage() {
  const { data: c, error } = useQuery({ queryKey: ['certificates'], queryFn: api.certificates })
  const can = useCan('policy.change')
  const [life, setLife] = useState(90)
  const set = useChange((v: { kind: string; life?: number }) => api.policy(v.kind, v.life))
  if (!c) return error ? <ErrorBox error={error} /> : <Spinner />
  const now = c.policy.kind === 'own' ? "each train's own life" : `${c.policy.life} days for every train, renewed ${c.policy.kind === 'late' ? 'after two thirds' : 'after one third'}`
  const own = c.test?.rows[0]
  const rows = c.test?.rows.filter((r) => r.kind === 'own' || r.life !== 14) ?? []
  return (
    <>
      <PageHead title="Certificates" action={<button className="btn-ghost" onClick={() => save('crl.pem')}><Download size={15} aria-hidden /> Cancelled list (CRL)</button>}>How long should a certificate last? If it is too short, a stored train comes back locked out. If it is too long, a stolen key stays useful for months.</PageHead>
      <div className="grid lg:grid-cols-[1.25fr_1fr] gap-4 items-start mb-4">
        {c.test && own && (
          <Section title="Lockouts and certificate life on 400 made-up trains" note="The rule picks lives from the first year of contacts. Lockouts are counted in the second year. Lower and further left is better.">
            <Key items={(['own', 'late', 'early'] as const).map((k) => ({ colour: COLOUR[k], label: NAME[k], kind: 'box' }))} />
            <div className="h-72"><ResponsiveContainer><ScatterChart margin={{ top: 22, right: 24, bottom: 24, left: 4 }}>
              <CartesianGrid stroke="#e7ece9" /><XAxis type="number" dataKey="mean_life" domain={[0, 380]} ticks={[0, 60, 120, 180, 240, 300, 360]} {...axis} label={{ value: 'Average certificate life (days)', position: 'bottom', fontSize: 12, fill: '#4c5f59' }} />
              <YAxis type="number" dataKey="locked" domain={[0, 400]} ticks={[0, 100, 200, 300, 400]} width={44} {...axis} label={{ value: 'Lockouts in a year', angle: -90, position: 'insideLeft', fontSize: 12, fill: '#4c5f59', style: { textAnchor: 'middle' } }} />
              <Tooltip content={<Tip />} cursor={false} />
              {(['late', 'early', 'own'] as const).map((k) => <Scatter key={k} data={rows.filter((r) => r.kind === k)} fill={COLOUR[k]} stroke="#fff" strokeWidth={2} isAnimationActive={false} shape={(p: { cx?: number; cy?: number }) => k === 'own' ? <path d={`M${p.cx} ${p.cy! - 9}l9 9-9 9-9-9z`} fill={COLOUR.own} stroke="#fff" strokeWidth={2} /> : <circle cx={p.cx} cy={p.cy} r={6} fill={COLOUR[k]} stroke="#fff" strokeWidth={2} />}>
                {k !== 'early' && <LabelList dataKey="locked" position="top" offset={10} fontSize={11} fill="#15231f" />}
              </Scatter>)}
            </ScatterChart></ResponsiveContainer></div>
            <p className="text-sm mt-2">With its own life, the fleet had <b>{many(own.locked, 'lockout')}</b> and an average life of <b>{Math.round(own.mean_life)} days</b>. The price is more renewals: {num(own.issued)} certificates in the year.</p>
            <details className="text-sm mt-2"><summary className="cursor-pointer text-brand">Show every rule as a table</summary>
              <table className="w-full mt-1"><thead><tr><th className="th">Rule</th><th className="th">Lockouts</th><th className="th">Average life</th><th className="th">Issued</th></tr></thead><tbody className="divide-y divide-line">{c.test.rows.map((r) => <tr key={r.rule}><td className="td">{r.rule}</td><td className="td">{num(r.locked)}</td><td className="td">{r.mean_life}</td><td className="td">{num(r.issued)}</td></tr>)}</tbody></table></details>
          </Section>
        )}
        <div className="space-y-4">
          <Section title="The rule in use">
            <p className="text-sm" data-testid="policy">Now: <b>{now}</b>.</p>
            <div className="mt-3 rounded-md bg-brand-soft p-3 text-sm"><b>Each train's own life.</b> Take its longest silence in the past year and add half again. Renew once a third of the life has gone, so that margin is always left.
              <button className="btn-primary mt-3 w-full" disabled={!can || set.isPending || c.policy.kind === 'own'} onClick={() => set.mutate({ kind: 'own' })}>Use each train's own life</button></div>
            <div className="mt-3 flex flex-wrap items-end gap-2"><label className="text-sm grow">Or one life for all<select className="input mt-1" value={life} onChange={(e) => setLife(+e.target.value)}>{[14, 30, 60, 90, 180, 365].map((x) => <option key={x} value={x}>{x} days</option>)}</select></label>
              <button className="btn-ghost" disabled={!can || set.isPending} onClick={() => set.mutate({ kind: 'late', life })}>Use this</button></div>
            {!can && <p className="text-xs text-ink-soft mt-2">Only the security lead can change the rule.</p>}
            <div className="mt-3 space-y-2">{set.isSuccess && <Good>Saved. Each train gets the new life at its next contact. Trains that are away keep the certificate they have.</Good>}<ErrorBox error={set.error} /></div>
          </Section>
          {c.revoked.length > 0 && <Section title="Cancelled certificates"><ul className="text-sm space-y-1">{c.revoked.map((r) => <li key={r.serial}><b>{r.device_id}</b>: {r.reason}</li>)}</ul></Section>}
        </div>
      </div>
      <div className="card overflow-x-auto" tabIndex={0} role="region" aria-label="Certificate life for each train"><table className="w-full" data-testid="lives"><thead><tr className="border-b border-line"><th className="th">Train</th><th className="th">Contact pattern</th><th className="th">Longest silence, past year</th><th className="th">Its own life</th><th className="th">Life under the rule in use</th><th className="th">Days left now</th></tr></thead>
        <tbody className="divide-y divide-line">{c.trains.map((t) => <tr key={t.id}><td className="td"><Link className="text-brand underline" to={`/train/${t.id}`}>{t.id}</Link></td><td className="td">{c.patterns[t.pattern]}</td><td className="td">{many(t.longest_gap, 'day')}</td><td className="td">{t.own_life} days</td><td className="td">{t.life_now} days</td><td className="td">{t.days_left > 0 ? t.days_left : <Chip tone="danger">Ended</Chip>}</td></tr>)}</tbody></table></div>
    </>
  )
}
