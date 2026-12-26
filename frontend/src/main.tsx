import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { StrictMode, type ReactNode } from 'react'
import { createRoot } from 'react-dom/client'
import { createHashRouter, Navigate, RouterProvider } from 'react-router-dom'
import { Layout } from './components/Layout'
import './index.css'
import { Guard } from './lib/session'
import { AttacksPage } from './pages/Attacks'
import { AuditPage } from './pages/Audit'
import { CertificatesPage } from './pages/Certificates'
import { EvidencePage } from './pages/Evidence'
import { FleetPage } from './pages/Fleet'
import { ReleasesPage } from './pages/Releases'
import { SignIn } from './pages/SignIn'
import { TrainPage } from './pages/Train'
import { VulnerabilitiesPage } from './pages/Vulnerabilities'
import { ZonesPage } from './pages/Zones'

const qc = new QueryClient({ defaultOptions: { queries: { staleTime: 5_000, refetchOnWindowFocus: false, retry: false } } })
const g = (can: string, el: ReactNode) => <Guard can={can}>{el}</Guard>
const router = createHashRouter([{
  element: <Layout />,
  children: [
    { path: '/', element: <SignIn /> },
    { path: '/fleet', element: g('fleet.read', <FleetPage />) },
    { path: '/train/:id', element: g('fleet.read', <TrainPage />) },
    { path: '/certificates', element: g('fleet.read', <CertificatesPage />) },
    { path: '/vulnerabilities', element: g('sbom.read', <VulnerabilitiesPage />) },
    { path: '/releases', element: g('fleet.read', <ReleasesPage />) },
    { path: '/zones', element: g('zones.read', <ZonesPage />) },
    { path: '/attacks', element: g('attacks.run', <AttacksPage />) },
    { path: '/audit', element: g('audit.read', <AuditPage />) },
    { path: '/evidence', element: <EvidencePage /> },
    { path: '*', element: <Navigate to="/" /> },
  ],
}])

createRoot(document.getElementById('root')!).render(<StrictMode><QueryClientProvider client={qc}><RouterProvider router={router} /></QueryClientProvider></StrictMode>)
