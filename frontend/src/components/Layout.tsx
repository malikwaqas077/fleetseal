import { useQueryClient } from '@tanstack/react-query'
import clsx from 'clsx'
import { BadgeCheck, Bug, FlaskConical, Layers, PackageCheck, RotateCcw, ScrollText, ShieldAlert, TrainFront } from 'lucide-react'
import { NavLink, Outlet, ScrollRestoration, useNavigate } from 'react-router-dom'
import { api } from '../api/client'
import { ROLE } from '../lib/format'
import { useMe, useMeta, useSwitch } from '../lib/session'

const NAV = [
  { to: '/fleet', label: 'Fleet', icon: TrainFront, open: false },
  { to: '/certificates', label: 'Certificates', icon: BadgeCheck, open: false },
  { to: '/vulnerabilities', label: 'Vulnerabilities', icon: Bug, open: false },
  { to: '/releases', label: 'Releases', icon: PackageCheck, open: false },
  { to: '/zones', label: 'Zones', icon: Layers, open: false },
  { to: '/attacks', label: 'Attack lab', icon: ShieldAlert, open: false },
  { to: '/audit', label: 'Log', icon: ScrollText, open: false },
  { to: '/evidence', label: 'Test results', icon: FlaskConical, open: true },
]

export function Layout() {
  const user = useMe().data?.user
  const meta = useMeta().data
  const swap = useSwitch()
  const qc = useQueryClient()
  const go = useNavigate()
  const reset = async () => { await api.reset(); qc.clear(); go('/') }
  return (
    <div className="min-h-full flex flex-col">
      <a href="#main" onClick={(e) => { e.preventDefault(); document.getElementById('main')?.focus() }} className="sr-only focus:not-sr-only focus:absolute focus:z-50 focus:bg-white focus:p-2">Skip to content</a>
      <header className="bg-steel text-white">
        <div className="mx-auto max-w-[1440px] px-5 pt-3 flex flex-wrap items-center gap-x-4 gap-y-2">
          <img src="./favicon.svg" alt="" className="h-9 w-9 ring-1 ring-white/25 rounded-lg" />
          <div><div className="font-display font-semibold text-lg leading-none">FleetSeal</div><div className="text-xs text-white/75 mt-1">Sample fleet of 24 fictional trains</div></div>
          {user && meta && (
            <div className="ml-auto flex flex-wrap items-center gap-3 text-sm">
              <label className="flex items-center gap-2">You are
                <select data-testid="who" className="rounded-md bg-white text-ink px-2 py-1.5 text-sm focus-visible:outline-2 focus-visible:outline-signal" value={meta.accounts.find((a) => a.role === user.role)!.email} disabled={swap.isPending} onChange={(e) => swap.mutate(e.target.value)}>
                  {meta.accounts.map((a) => <option key={a.email} value={a.email}>{a.name}, {ROLE[a.role].toLowerCase()}</option>)}
                </select>
              </label>
              <button onClick={reset} className="inline-flex items-center gap-1.5 cursor-pointer hover:underline"><RotateCcw size={15} aria-hidden /> Reset demo</button>
            </div>
          )}
        </div>
        <nav className="mx-auto max-w-[1440px] px-4 pt-2 flex gap-1 overflow-x-auto min-h-3" aria-label="Main">
          {NAV.filter((n) => n.open || user).map(({ to, label, icon: Icon }) => (
            <NavLink key={to} to={to} className={({ isActive }) => clsx('flex items-center gap-1.5 rounded-t-md px-3 py-2 text-sm whitespace-nowrap transition-colors focus-visible:outline-2 focus-visible:outline-signal focus-visible:-outline-offset-2',
              isActive ? 'bg-floor text-ink font-medium' : 'text-white/85 hover:bg-white/10')}><Icon size={15} aria-hidden /> {label}</NavLink>
          ))}
        </nav>
      </header>
      <main id="main" tabIndex={-1} className="flex-1 mx-auto w-full max-w-[1440px] px-5 py-6 outline-none"><Outlet /></main>
      <footer className="border-t border-line text-xs text-ink-soft">
        <div className="mx-auto max-w-[1440px] px-5 py-3 flex flex-wrap gap-x-4 gap-y-1">
          <span>FleetSeal 0.1.0 by Waqas Ahmad. A self-initiated demo with made-up trains and real vulnerability data. Not affiliated with Petards or the University of Huddersfield, and not approved for use on a railway.</span>
          <a className="underline" href="https://github.com/malikwaqas077/fleetseal">Source on GitHub</a>
          <a className="underline" href="api/docs">API docs</a>
        </div>
      </footer>
      <ScrollRestoration />
    </div>
  )
}
