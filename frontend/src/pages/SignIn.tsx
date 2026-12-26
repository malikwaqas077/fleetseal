import { useMutation, useQueryClient } from '@tanstack/react-query'
import { BadgeCheck, Bug, Layers } from 'lucide-react'
import { useNavigate } from 'react-router-dom'
import { api } from '../api/client'
import type { Role } from '../api/types'
import { ErrorBox, Section, Spinner } from '../components/ui'
import { ROLE } from '../lib/format'
import { useMeta } from '../lib/session'

const DOES: Record<Role, string> = {
  engineer: 'Works through vulnerabilities and prepares releases. Cannot sign them.', security_lead: 'Holds one of the two release keys and sets the certificate rule.', release_manager: 'Holds the other release key and can stop a rollout.',
  safety: 'Decides on releases that come close to the safety limits.', operations: 'Watches the fleet, cancels stolen devices and lets locked-out ones back in.',
}
const POINTS = [
  [BadgeCheck, 'Certificates that survive silence', 'Each train gets a certificate life that suits how long it goes without contact.'],
  [Layers, 'Security updates stay away from safety', 'The office checks the boundary before signing. The train checks it again before installing.'],
  [Bug, 'Known vulnerabilities, in order', 'Parts lists are matched to 69,000 real records without sending them anywhere.'],
] as const

export function SignIn() {
  const meta = useMeta()
  const qc = useQueryClient()
  const go = useNavigate()
  const login = useMutation({ mutationFn: (email: string) => api.login(email, meta.data!.password), onSuccess: (me) => { qc.setQueryData(['me'], me); go('/fleet') } })
  if (!meta.data) return meta.error ? <ErrorBox error={meta.error} /> : <Spinner />
  return (
    <div className="grid lg:grid-cols-[1.05fr_1fr] gap-8 items-start pt-4">
      <div>
        <h1 className="text-4xl font-semibold leading-tight text-balance">Keep trains secure, even when they are out of reach</h1>
        <p className="text-lg text-ink-soft mt-3 max-w-prose">A train can be offline for weeks. Its certificates still expire, and its software still gets new vulnerabilities. FleetSeal looks after both, and never touches the safety software.</p>
        <ul className="mt-7 space-y-5">
          {POINTS.map(([Icon, t, d]) => <li key={t} className="flex gap-3"><span className="h-10 w-10 shrink-0 rounded-lg bg-steel text-signal grid place-items-center"><Icon size={20} aria-hidden /></span><div><h2 className="font-semibold">{t}</h2><p className="text-[15px] text-ink-soft">{d}</p></div></li>)}
        </ul>
      </div>
      <Section title="Choose who you are" note="These people are made up. You get your own private copy of the fleet for 12 hours, and you can switch person at any time.">
        <ul className="divide-y divide-line">
          {meta.data.accounts.map((a) => (
            <li key={a.email} className="py-3 flex flex-wrap items-center gap-3">
              <div className="grow basis-60"><div className="font-medium">{ROLE[a.role]}</div><p className="text-sm text-ink-soft">{DOES[a.role]}</p></div>
              <button className={a.role === 'engineer' ? 'btn-primary' : 'btn-ghost'} disabled={login.isPending} onClick={() => login.mutate(a.email)}>Enter as {a.name}</button>
            </li>
          ))}
        </ul>
        <ErrorBox error={login.error} />
      </Section>
    </div>
  )
}
