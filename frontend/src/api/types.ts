export type Role = 'engineer' | 'security_lead' | 'release_manager' | 'safety' | 'operations'
export type Product = 'door' | 'video'
export type Group = 'now' | 'next' | 'routine' | 'wait' | 'low'
export interface Meta { accounts: { email: string; name: string; role: Role }[]; password: string; extras: Record<string, string>; groups: Record<Group, string>; rules: [Group, string][]; justifications: Record<string, string>; sources: Record<string, string> }
export interface Me { user: { name: string; role: Role; can: string[] } | null; csrf?: string }
export interface Policy { kind: 'own' | 'late' | 'early'; life: number | null }
export interface DeviceRow { id: string; train_id: string; product: Product; last: string; version: number; safety_sha: string | null; safety_ok: boolean | null; status: string; note: string; issued: string; expires: string; days_left: number; silent_days: number; state: 'ok' | 'expired' | 'locked' | 'cancelled'; newest: boolean }
export interface Train<D = DeviceRow> { id: string; pattern: string; recent: string[]; devices: D[] }
export interface Fleet { today: string; trains: Train[]; newest: Record<Product, number>; patterns: Record<string, string>; policy: Policy; figures: Record<'devices' | 'working' | 'locked' | 'newest' | 'safety_same' | 'safety_total' | 'silent', number> }
export interface DeviceFull extends DeviceRow { slots: Record<'A' | 'B', { version: number; sha: string; active: boolean } | null>; certs: { serial: string; issued: string; expires: string; status: string; reason: string | null }[]; pem: string; events: { day: string; kind: string; text: string }[] }
export interface TrainFull extends Train<DeviceFull> { longest_gap: number; own_life: number }
export interface Rule { rule: string; kind: 'own' | 'late' | 'early'; life: number | null; locked: number; trains_locked: number; issued: number; mean_life: number }
export interface RenewalTest { trains: number; rows: Rule[]; own_by_pattern: Record<string, Rule> }
export interface Certificates { policy: Policy; trains: { id: string; pattern: string; longest_gap: number; own_life: number; life_now: number; days_left: number }[]; test: RenewalTest | null; patterns: Record<string, string>; margin: number; revoked: { serial: string; device_id: string; reason: string }[] }
export interface Finding { cve: string; package: string; version: string; fixed: string | null; cvss: number | null; epss: number; exploited: string | null; faces_network: boolean; group: Group; decision?: { id: number; status: string; justification: string; detail: string; proposed_by: string; approved_by: string | null } | null }
export interface Findings { product: Product; version: number; packages: number; counts: Record<Group, number>; running: Record<string, number>; items: Finding[]; shown_of: number; waiting: Finding[] }
export interface Checked { name: string; packages: number; other: number; unmarked: number; counts: Record<Group, number>; items: Finding[]; total: number }
export interface Release {
  id: number; product: Product; version: number; status: 'blocked' | 'assessment' | 'signing' | 'rollout' | 'stopped' | 'complete'; created: string; created_by: string; note: string; sha256: string
  closes: { cve: string; package: string; group: Group }[]; impact: { route: string; reasons: string[]; from: number; left: number; upgrades: { package: string; from: string; to: string }[] }
  assessed_by: string | null; assessment: string | null; signatures: Partial<Record<Role, string>>; rollout: { ring: number; since: string; log: { day: string; text: string }[] } | null; progress: { trains: number; devices: number; done: number }[] | null
}
export interface Releases { releases: Release[]; holders: Record<string, string>; list_versions: Record<string, number>; key_changes: { id: number; holder: Role; reason: string; asked_by: string; confirmed_by: string | null }[] }
export interface Attack { id: string; title: string; about: string }
export interface AttackResult extends Attack { stopped: boolean; check: string | null; text: string }
export interface Zones { zones: { id: string; name: string; note: string; level: number }[]; links: { from: string; to: string; what: string; two_way: boolean }[]; problems: { rule: string; path: string[] }[]; ideas: Record<string, string>; idea: string | null }
export interface Audit { broken: number | null; rows: { id: number; at: string; actor: string; action: string; detail: Record<string, unknown>; hash: string }[] }
export interface Evidence {
  versions: { pairs: number; wrong: number } | null; matching: { checked_on: string; lists: { name: string; packages: number; both: number; only_ours: number; only_osv: number }[] } | null; renewal: RenewalTest | null
  load: { people: number; requests: number; errors: number; per_second: number; steps: { step: string; typical_ms: number; slow_ms: number }[] } | null; permissions: Record<string, Role[]>; roles: Role[]
}
