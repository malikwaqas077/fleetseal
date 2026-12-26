import { useQuery } from '@tanstack/react-query'
import { Check } from 'lucide-react'
import { api } from '../api/client'
import { ErrorBox, PageHead, Section, Spinner } from '../components/ui'
import { cap, day, many, num, ROLE } from '../lib/format'

export function EvidencePage() {
  const { data: e, error } = useQuery({ queryKey: ['evidence'], queryFn: api.evidence })
  if (!e) return error ? <ErrorBox error={error} /> : <Spinner />
  const own = e.renewal?.rows[0], fixed = e.renewal?.rows.find((r) => r.kind === 'late' && r.life === 180)
  return (
    <>
      <PageHead title="Test results">What was checked, against what, and what the checks do not prove.</PageHead>
      <div className="grid lg:grid-cols-2 gap-4 items-start">
        {e.matching && <Section title="Vulnerability matching against the live OSV service" note={`Checked on ${day(e.matching.checked_on)}. The last three lists are scans of public container images that were not used during development.`}>
          <div className="overflow-x-auto" tabIndex={0} role="region" aria-label="Matching results"><table className="w-full" data-testid="matching"><thead><tr className="border-b border-line"><th className="th">Parts list</th><th className="th">Packages</th><th className="th">Same findings</th><th className="th">Only ours</th><th className="th">Only OSV</th></tr></thead><tbody className="divide-y divide-line">{e.matching.lists.map((l) => <tr key={l.name}><td className="td">{l.name}</td><td className="td">{l.packages}</td><td className="td">{num(l.both)}</td><td className="td">{l.only_ours}</td><td className="td">{l.only_osv}</td></tr>)}</tbody></table></div>
          <p className="text-sm text-ink-soft mt-2">Both sides use the same records, so this proves the offline matching, not that the records are complete.{e.versions && ` Version ordering also agreed with Debian's own dpkg tool on ${num(e.versions.pairs - e.versions.wrong)} of ${num(e.versions.pairs)} pairs.`}</p></Section>}
        {own && fixed && <Section title="Certificate life" note={`${e.renewal!.trains} made-up trains. Lives were chosen from year one and tested on year two.`}>
          <dl className="grid grid-cols-2 gap-3 text-sm"><div className="rounded-md bg-brand-soft p-3"><dt>Each train's own life</dt><dd className="font-display text-xl font-semibold">{many(own.locked, 'lockout')}</dd><dd>Average life {Math.round(own.mean_life)} days</dd></div><div className="rounded-md bg-panel p-3"><dt>180 days for all, renewed late</dt><dd className="font-display text-xl font-semibold">{many(fixed.locked, 'lockout')}</dd><dd>Average life {fixed.mean_life} days</dd></div></dl>
          <p className="text-sm text-ink-soft mt-2">Contact days come from a simple model, and stored trains never stay away for more than 80 days in it. Real contact records could change the result. It also needs about {Math.round(own.issued / fixed.issued)} times as many renewals.</p></Section>}
        {e.load && <Section title={`${e.load.people} people at once`} note={`${num(e.load.requests)} requests, ${e.load.errors} errors, ${e.load.per_second} a second, on a small office computer.`}><table className="w-full"><thead><tr className="border-b border-line"><th className="th">Step</th><th className="th">Typical</th><th className="th">Slowest 5%</th></tr></thead><tbody className="divide-y divide-line">{e.load.steps.map((s) => <tr key={s.step}><td className="td">{s.step}</td><td className="td">{num(s.typical_ms)} ms</td><td className="td">over {num(s.slow_ms)} ms</td></tr>)}</tbody></table></Section>}
        <Section title="Who may do what" note="An automated test tries every role on every route."><div className="overflow-x-auto" tabIndex={0} role="region" aria-label="Permissions"><table className="w-full"><thead><tr className="border-b border-line"><th className="th">Action</th>{e.roles.map((r) => <th key={r} className="th whitespace-normal!">{ROLE[r]}</th>)}</tr></thead><tbody className="divide-y divide-line">{Object.entries(e.permissions).map(([p, roles]) => <tr key={p}><td className="td">{cap(p.replace('.', ': '))}</td>{e.roles.map((r) => <td key={r} className="td">{roles.includes(r) ? <Check size={15} className="text-good" aria-label="Yes" /> : <span className="text-ink-soft">No</span>}</td>)}</tr>)}</tbody></table></div></Section>
        <Section title="What this does not prove" className="lg:col-span-2"><ul className="list-disc pl-5 text-sm space-y-1 max-w-prose"><li>It is not a safety case and it has no approval. The impact check helps an assessor. It does not replace one.</li><li>Trains, images and keys are software stand-ins. Real devices need secure boot, a hardware key store and tested partitioning.</li><li>All keys are in one database here. In service, the root keys stay offline and the release keys live in separate hardware.</li><li>Only Debian 12 packages are covered. Firmware, the kernel and bought-in software need other sources.</li></ul></Section>
      </div>
    </>
  )
}
