import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api/client'
import { Spinner } from '../components/ui'

export const useMe = () => useQuery({ queryKey: ['me'], queryFn: api.me, staleTime: Infinity })
export const useMeta = () => useQuery({ queryKey: ['meta'], queryFn: api.meta })

/** Hides pages a role cannot use. This is only for tidiness: the server checks every request itself. */
export function Guard({ can, children }: { can: string; children: ReactNode }) {
  const { data, isPending } = useMe()
  if (isPending) return <Spinner />
  if (!data?.user) return <div className="card p-6 max-w-md"><h1 className="font-semibold text-lg">Please sign in</h1><p className="text-sm text-ink-soft mt-1 mb-4">This page is for signed-in users.</p><Link className="btn-primary" to="/">Go to sign in</Link></div>
  if (!data.user.can.includes(can)) return <div className="card p-6 max-w-md"><h1 className="font-semibold text-lg">Your role cannot open this page</h1><p className="text-sm text-ink-soft mt-1 mb-4">You are signed in as {data.user.name}. Switch to another demo account to see it.</p><Link className="btn-primary" to="/">Switch account</Link></div>
  return children
}

/** Sign in as another demo person and stay on the same page. */
export function useSwitch() {
  const qc = useQueryClient()
  const meta = useMeta()
  return useMutation({
    mutationFn: (email: string) => api.login(email, meta.data!.password),
    onSuccess: (me) => { qc.setQueryData(['me'], me); qc.invalidateQueries({ predicate: (q) => q.queryKey[0] !== 'me' && q.queryKey[0] !== 'meta' }) },
  })
}
/** A change on the server: run it, then refresh everything on screen. */
export function useChange<V, R>(fn: (v: V) => Promise<R>, done?: (r: R) => void) {
  const qc = useQueryClient()
  return useMutation({ mutationFn: fn, onSuccess: async (r) => { await qc.invalidateQueries({ predicate: (q) => q.queryKey[0] !== 'me' && q.queryKey[0] !== 'meta' }); done?.(r) } })
}
export const useCan = (p: string) => Boolean(useMe().data?.user?.can.includes(p))
