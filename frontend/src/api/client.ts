import type * as T from './types'

let csrf = ''
export class ApiError extends Error {
  constructor(message: string, public status: number) { super(message) }
}

// The first reply sets the cookie for this visitor's private copy. Later requests must wait for it, or each would get its own copy.
let ready: Promise<unknown> | null = null

async function send(path: string, init: RequestInit = {}): Promise<Response> {
  await (ready ??= fetch('api/meta').catch(() => { ready = null }))
  const json = typeof init.body === 'string' ? { 'Content-Type': 'application/json' } : undefined
  const r = await fetch(`api/${path}`, { ...init, headers: { 'X-CSRF': csrf, ...json } })
  if (!r.ok) {
    const d = (await r.json().catch(() => null))?.detail
    throw new ApiError(typeof d === 'string' ? d : Array.isArray(d) ? d.map((x) => `${x.loc?.at(-1)}: ${x.msg}`).join('. ') : `Request failed (${r.status})`, r.status)
  }
  return r
}
const get = <R,>(path: string, init?: RequestInit): Promise<R> => send(path, init).then((r) => r.json())
const post = <R,>(path: string, body?: unknown): Promise<R> => get(path, { method: 'POST', body: body instanceof FormData ? body : JSON.stringify(body ?? {}) })
const keep = (m: T.Me): T.Me => { csrf = m.csrf ?? ''; return m }

export const api = {
  meta: () => get<T.Meta>('meta'),
  me: () => get<T.Me>('me').then(keep),
  login: (email: string, password: string) => post<T.Me>('login', { email, password }).then(keep),
  logout: () => post('logout').then(() => { csrf = '' }),
  reset: () => post('reset').then(() => { csrf = '' }),
  fleet: () => get<T.Fleet>('fleet'),
  train: (id: string) => get<T.TrainFull>(`trains/${id}`),
  run: (days: number) => post<{ today: string; contacts: number }>('fleet/run', { days }),
  revoke: (id: string, reason: string) => post(`devices/${id}/revoke`, { reason }),
  recover: (id: string) => post<{ code: string }>(`devices/${id}/recover`),
  certificates: () => get<T.Certificates>('certificates'),
  policy: (kind: string, life?: number) => post('policy', { kind, ...(life ? { life } : {}) }),
  findings: (p: T.Product, group: T.Group) => get<T.Findings>(`sbom/${p}?group=${group}`),
  checkFile: (f: File) => { const d = new FormData(); d.append('file', f); return post<T.Checked>('check-file', d) },
  notAffected: (b: { product: T.Product; cve: string; package: string; justification: string; detail: string }) => post('decisions', b),
  decide: (id: number, accept: boolean) => post(`decisions/${id}`, { accept }),
  releases: () => get<T.Releases>('releases'),
  prepare: (b: { product: T.Product; groups: string[]; extra: string; note: string }) => post<{ id: number }>('releases', b),
  assess: (id: number, accept: boolean, text: string) => post(`releases/${id}/assess`, { accept, text }),
  sign: (id: number) => post<{ published: boolean }>(`releases/${id}/sign`),
  stop: (id: number, reason: string) => post(`releases/${id}/stop`, { reason }),
  askKey: (holder: string, reason: string) => post('keys', { holder, reason }),
  confirmKey: (id: number) => post(`keys/${id}/confirm`),
  attacks: () => get<T.Attack[]>('attacks'),
  attack: (id: string) => post<T.AttackResult>(`attacks/${id}`),
  zones: (idea: string | null) => get<T.Zones>(`zones${idea ? `?idea=${idea}` : ''}`),
  audit: () => get<T.Audit>('audit'),
  evidence: () => get<T.Evidence>('evidence'),
}
