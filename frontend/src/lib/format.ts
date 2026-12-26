export const day = (iso: string) => new Date(iso + 'T12:00:00').toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' })
export const short = (iso: string) => new Date(iso + 'T12:00:00').toLocaleDateString('en-GB', { day: 'numeric', month: 'short' })
export const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1).replaceAll('_', ' ')
export const many = (n: number, one: string, more = one + 's') => `${n.toLocaleString('en-GB')} ${n === 1 ? one : more}`
export const num = (n: number) => n.toLocaleString('en-GB')
/** Chance as a percentage. Very small ones are not rounded down to zero. */
export const chance = (p: number) => (p > 0 && p < 0.001 ? 'under 0.1%' : p >= 0.995 ? 'over 99%' : `${(p * 100).toFixed(p < 0.1 ? 1 : 0)}%`)
export const add = (iso: string, days: number) => { const d = new Date(iso + 'T12:00:00Z'); d.setUTCDate(d.getUTCDate() + days); return d.toISOString().slice(0, 10) }
export const between = (a: string, b: string) => Math.round((Date.parse(b + 'T12:00:00Z') - Date.parse(a + 'T12:00:00Z')) / 86_400_000)
export const ROLE: Record<string, string> = { engineer: 'Security engineer', security_lead: 'Security lead', release_manager: 'Release manager', safety: 'Safety engineer', operations: 'Fleet operations' }
export const PRODUCT: Record<string, string> = { door: 'Door computer', video: 'Video recorder' }
