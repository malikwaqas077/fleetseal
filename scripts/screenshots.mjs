// Pictures for the README. Run from frontend/: PW_CHROME=/usr/bin/google-chrome node ../scripts/screenshots.mjs <base-url>
import { createRequire } from 'node:module'
const { chromium } = createRequire(process.cwd() + '/')('@playwright/test')
const base = process.argv[2] ?? 'http://127.0.0.1:8516/fleetseal/'
const b = await chromium.launch({ executablePath: process.env.PW_CHROME })
const p = await b.newPage({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2 })
const shot = async (n) => { await p.waitForTimeout(1200); await p.screenshot({ path: `../docs/${n}.png` }) }
await p.goto(base); await p.getByRole('button', { name: 'Enter as Ravi Anand' }).click(); await p.getByTestId('trains').waitFor(); await shot('fleet')
await p.goto(base + '#/zones'); await p.getByRole('button', { name: /send commands/ }).click(); await shot('zones')
await p.goto(base + '#/attacks'); await p.getByRole('button', { name: /Run all/ }).click(); await p.getByTestId('two_keys').getByText('Got through').waitFor({ timeout: 60000 }); await shot('attacks')
await b.close()
