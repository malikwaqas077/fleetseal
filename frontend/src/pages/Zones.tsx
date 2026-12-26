import { useQuery } from '@tanstack/react-query'
import clsx from 'clsx'
import { AlertTriangle } from 'lucide-react'
import { useState } from 'react'
import { api } from '../api/client'
import type { Zones } from '../api/types'
import { ErrorBox, Good, PageHead, Section, Spinner } from '../components/ui'

const W = 178, H = 74
const AT: Record<string, [number, number]> = { wayside: [16, 60], passenger: [16, 270], gateway: [286, 60], video_net: [286, 270], security: [560, 60], safety: [560, 270] }
type Pt = [number, number]
function ends(a: string, b: string): [Pt, Pt] {
  const [ax, ay] = AT[a], [bx, by] = AT[b]
  const dx = bx - ax, dy = by - ay
  if (dx === 0) return dy > 0 ? [[ax + W / 2, ay + H], [bx + W / 2, by]] : [[ax + W / 2, ay], [bx + W / 2, by + H]]
  if (dy === 0) return dx > 0 ? [[ax + W, ay + H / 2], [bx, by + H / 2]] : [[ax, ay + H / 2], [bx + W, by + H / 2]]
  return [[ax + (dx > 0 ? W : 0), ay + (dy > 0 ? H - 8 : 8)], [bx + (dx > 0 ? 0 : W), by + (dy > 0 ? 8 : H - 8)]]
}
function Picture({ z }: { z: Zones }) {
  const on = new Set(z.problems.flatMap((p) => p.path.slice(1).map((n, i) => `${p.path[i]}>${n}`)))
  const name = Object.fromEntries(z.zones.map((x) => [x.id, x.name]))
  return (
    <div className="overflow-x-auto" tabIndex={0} role="region" aria-label="Zone diagram"><svg viewBox="0 0 760 372" className="w-full min-w-[640px]" role="img" aria-label="Zones on and off the train, with the links between them. The list below says the same in words.">
      <defs>{[['ok', '#4c5f59'], ['new', '#0f6b5c'], ['bad', '#b3261e']].map(([k, c]) => <marker key={k} id={k} viewBox="0 0 8 8" refX="7" refY="4" markerWidth="13" markerHeight="13" markerUnits="userSpaceOnUse" orient="auto-start-reverse"><path d="M0 0L8 4L0 8z" fill={c} /></marker>)}</defs>
      <rect x="262" y="14" width="492" height="350" rx="26" fill="#f3f5f3" stroke="#d0d8d4" strokeWidth="2" /><text x="284" y="40" fontSize="13" fill="#4c5f59">On the train</text>
      <rect x="544" y="46" width="200" height="306" rx="12" fill="none" stroke="#4c5f59" strokeDasharray="3 4" /><text x="556" y="212" fontSize="12" fill="#4c5f59">One computer,</text><text x="556" y="228" fontSize="12" fill="#4c5f59">two areas</text>
      {z.links.map((l, i) => {
        const [a, b] = ends(l.from, l.to), bad = on.has(`${l.from}>${l.to}`) || (l.two_way && on.has(`${l.to}>${l.from}`)), extra = z.idea && i === z.links.length - 1
        const shift = l.from === 'security' && l.to === 'safety' ? 40 : 0
        const k = bad ? 'bad' : extra ? 'new' : 'ok'
        return <line key={i} x1={a[0] + shift} y1={a[1]} x2={b[0] + shift} y2={b[1]} stroke={{ bad: '#b3261e', new: '#0f6b5c', ok: '#4c5f59' }[k]} strokeWidth={bad || extra ? 3.5 : 2} strokeDasharray={extra ? '7 4' : undefined} markerEnd={`url(#${k})`} markerStart={l.two_way ? `url(#${k})` : undefined}><title>{`${name[l.from]} to ${name[l.to]}: ${l.what}`}</title></line>
      })}
      {z.zones.map((x) => {
        const [px, py] = AT[x.id], safe = x.id === 'safety'
        const words = x.name.replace('Door computer: ', '')
        return <g key={x.id}><rect x={px} y={py} width={W} height={H} rx="9" fill={safe ? '#f2c230' : x.level >= 3 ? '#12302b' : '#fff'} stroke={safe ? '#15231f' : '#12302b'} strokeWidth="1.500" /><text x={px + W / 2} y={py + 32} textAnchor="middle" fontSize="15" fontWeight="600" fill={x.level === 3 ? '#fff' : '#15231f'}>{words.charAt(0).toUpperCase() + words.slice(1)}</text><text x={px + W / 2} y={py + 52} textAnchor="middle" fontSize="12" fill={x.level === 3 ? '#dfe9e6' : '#15231f'}>{{ wayside: 'Depot, mobile network', passenger: 'Anyone can join', gateway: 'The only way in', video_net: 'Cameras, recorder', security: 'Updated by FleetSeal', safety: 'SIL 2, frozen' }[x.id]}</text></g>
      })}
    </svg></div>
  )
}

export function ZonesPage() {
  const [idea, setIdea] = useState<string | null>(null)
  const { data: z, error } = useQuery({ queryKey: ['zones', idea], queryFn: () => api.zones(idea), placeholderData: (p) => p })
  if (!z) return error ? <ErrorBox error={error} /> : <Spinner />
  const name = Object.fromEntries(z.zones.map((x) => [x.id, x.name]))
  return (
    <>
      <PageHead title="Zones and links">Security changes often and safety must not. The design keeps them apart, and any new link is checked before someone builds it.</PageHead>
      <div className="grid lg:grid-cols-[1.7fr_1fr] gap-4 items-start">
        <Section title="Sample onboard design"><Picture z={z} />
          <table className="w-full mt-3"><thead><tr className="border-b border-line"><th className="th">From</th><th className="th">To</th><th className="th">What may pass</th></tr></thead><tbody className="divide-y divide-line">{z.links.map((l, i) => <tr key={i}><td className="td">{name[l.from]}</td><td className="td">{name[l.to]}</td><td className="td">{l.what}{l.two_way ? '' : ' (one way)'}</td></tr>)}</tbody></table></Section>
        <div className="space-y-4">
          <Section title="Try a new link" note="Each one sounds reasonable in a meeting.">
            <div className="space-y-2">{Object.entries(z.ideas).map(([k, v]) => <button key={k} aria-pressed={idea === k} className={clsx('w-full text-left rounded-md border px-3 py-2.5 text-sm cursor-pointer', idea === k ? 'border-brand ring-1 ring-brand bg-brand-soft' : 'border-line hover:bg-floor')} onClick={() => setIdea(idea === k ? null : k)}>{v}</button>)}</div>
          </Section>
          <Section title="Result"><div data-testid="zone-result">{z.problems.length === 0 ? <Good>{z.idea ? 'This link breaks no rule. It still needs a review.' : 'The design follows both rules.'}</Good>
            : <ul className="space-y-2">{z.problems.map((p) => <li key={p.rule + p.path[0]} className="flex gap-2 rounded-md bg-danger-soft text-danger text-sm p-3"><AlertTriangle size={16} className="shrink-0 mt-0.5" aria-hidden /><div><b>{p.rule}</b><br />{p.path.map((x) => name[x]).join(' → ')}</div></li>)}</ul>}</div>
            <p className="text-sm text-ink-soft mt-3">Rule 1: nothing may send into the safety area, directly or through another zone. Rule 2: public networks come in through the gateway.</p></Section>
        </div>
      </div>
    </>
  )
}
