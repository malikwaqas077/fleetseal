import { useQuery } from '@tanstack/react-query'
import clsx from 'clsx'
import { AlertTriangle, ShieldCheck } from 'lucide-react'
import { Link } from 'react-router-dom'
import { api } from '../api/client'
import type { DeviceRow, Fleet, Train } from '../api/types'
import { Clock } from '../components/Clock'
import { Chip, ErrorBox, PageHead, Spinner } from '../components/ui'
import { between, day, many } from '../lib/format'

const PAST = 45, AHEAD = 90
/** Less than a third of its life is left, so a renewal is overdue. */
const low = (d: DeviceRow) => d.days_left < between(d.issued, d.expires) / 3
const x = (d: number) => ((d + PAST) / (PAST + AHEAD)) * 100

/** Dots are contacts. The bar is how long the certificate still lasts if the train stays away. */
export function Line({ today, train }: { today: string; train: Train }) {
  const left = Math.min(...train.devices.map((d) => d.days_left))
  const bad = train.devices.some((d) => d.state !== 'ok')
  const near = train.devices.some(low)
  return (
    <svg viewBox="0 0 100 14" preserveAspectRatio="none" className="w-full h-8" role="img" aria-label={`${many(train.recent.length, 'contact')} in the last ${PAST} days. ${bad ? 'Locked out.' : `The certificate lasts ${left} more days.`}`}>
      <title>{bad ? 'Locked out' : `Certificate lasts until ${day(train.devices.reduce((a, d) => (d.expires < a ? d.expires : a), '9999'))}`}</title>
      <rect x="0" y="6.500" width="100" height="1" fill="#d0d8d4" />
      {left > 0 && !bad && <rect x={x(0)} y="4" width={Math.min(left, AHEAD) / (PAST + AHEAD) * 100} height="6" fill={near ? '#c2571a' : '#0f8a75'} />}
      {train.recent.map((d) => <rect key={d} x={x(between(today, d)) - 0.3} y="3" width="0.600" height="8" fill="#15231f" />)}
      <rect x={x(0) - 0.15} y="0" width="0.300" height="14" fill="#15231f" />
    </svg>
  )
}
export function StateChip({ d }: { d: DeviceRow }) {
  if (d.state === 'cancelled') return <Chip tone="danger">Cancelled</Chip>
  if (d.state !== 'ok') return <Chip tone="danger">{d.state === 'locked' ? 'Locked out' : 'Certificate ended'}</Chip>
  if (d.status === 'failed') return <Chip tone="warn">Went back</Chip>
  if (d.note) return <Chip tone="brand">Updating</Chip>
  return null
}
function Version({ d, f }: { d: DeviceRow; f: Fleet }) {
  return <div className="flex flex-wrap items-center gap-1.5"><span className={clsx('font-medium', !d.newest && 'text-warn')}>v{d.version}</span>{!d.newest && <span className="text-xs text-ink-soft">of v{f.newest[d.product]}</span>}<StateChip d={d} /></div>
}

export function FleetPage() {
  const { data: f, error } = useQuery({ queryKey: ['fleet'], queryFn: api.fleet })
  if (!f) return error ? <ErrorBox error={error} /> : <Spinner />
  const n = f.figures
  const risk = f.trains.filter((t) => t.devices.some((d) => d.state === 'ok' && low(d)) && t.devices[0].silent_days > 7)
  const tiles = [
    ['Devices with a valid certificate', `${n.working} of ${n.devices}`, n.locked ? `${n.locked} locked out` : 'None locked out', n.locked > 0],
    ['Running the newest software', `${n.newest} of ${n.devices}`, 'Door computers and video recorders', false],
    ['Safety software unchanged', `${n.safety_same} of ${n.safety_total}`, 'Measured on the train at every contact', n.safety_same !== n.safety_total],
    ['Trains silent for over a week', String(n.silent), 'Normal for stored trains', false],
  ] as const
  return (
    <>
      <PageHead title="Fleet" action={<Clock today={f.today} />}>Move the calendar and watch trains call in, renew their certificates and collect updates.</PageHead>
      <dl className="grid sm:grid-cols-2 xl:grid-cols-4 gap-3 mb-4" data-testid="figures">
        {tiles.map(([l, v, note, bad]) => <div key={l} className="card p-4"><dt className="text-sm text-ink-soft">{l}</dt><dd className="text-2xl font-semibold font-display mt-1">{v}</dd><dd className={clsx('text-xs mt-1', bad ? 'text-danger font-medium' : 'text-ink-soft')}>{note}</dd></div>)}
      </dl>
      {risk.length > 0 && <div className="flex gap-2 rounded-md bg-warn-soft text-warn text-sm px-3 py-2 mb-4" data-testid="risk"><AlertTriangle size={16} className="mt-0.5 shrink-0" aria-hidden /><span>{risk.map((t) => `${t.id} has been silent for ${t.devices[0].silent_days} days and its certificate lasts ${Math.min(...t.devices.map((d) => d.days_left))} more`).join('. ')}. No rule change can reach a train that is away.</span></div>}
      <div className="card overflow-x-auto" tabIndex={0} role="region" aria-label="Trains">
        <table className="w-full min-w-[900px]" data-testid="trains">
          <thead><tr className="border-b border-line"><th className="th">Train</th><th className="th">Contact</th><th className="th w-[38%]">Last {PAST} days of contacts, and certificate life ahead</th><th className="th">Door computer</th><th className="th">Video recorder</th><th className="th">Safety software</th></tr></thead>
          <tbody className="divide-y divide-line">
            {f.trains.map((t) => {
              const door = t.devices.find((d) => d.product === 'door')!, video = t.devices.find((d) => d.product === 'video')!
              return (
                <tr key={t.id} className="hover:bg-floor">
                  <td className="td"><Link className="font-medium text-brand underline underline-offset-2" to={`/train/${t.id}`}>{t.id}</Link></td>
                  <td className="td"><div>{door.silent_days === 0 ? 'Today' : `${many(door.silent_days, 'day')} ago`}</div><div className="text-xs text-ink-soft">{f.patterns[t.pattern]}</div></td>
                  <td className="td"><Line today={f.today} train={t} /></td>
                  <td className="td"><Version d={door} f={f} /></td><td className="td"><Version d={video} f={f} /></td>
                  <td className="td">{door.safety_ok ? <span className="inline-flex items-center gap-1 text-good text-sm"><ShieldCheck size={15} aria-hidden /> Unchanged</span> : <Chip tone="danger">Changed</Chip>}</td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
      <p className="text-xs text-ink-soft mt-2">The thin upright line is today. Each mark to its left is a contact. The bar to its right shows how long the certificate still lasts, up to {AHEAD} days. Orange means that less than a third of its life is left.</p>
    </>
  )
}
