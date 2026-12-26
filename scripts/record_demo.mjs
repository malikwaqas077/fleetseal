// Record the captioned walkthrough from the running app (Playwright stills joined with ffmpeg).
// Run from frontend/: PW_CHROME=/usr/bin/google-chrome node ../scripts/record_demo.mjs <base-url> <out.mp4>
import { execFileSync } from 'node:child_process'
import { mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, join, resolve } from 'node:path'
const { chromium } = createRequire(process.cwd() + '/')('@playwright/test')

const base = process.argv[2] ?? 'http://127.0.0.1:8516/fleetseal/'
const out = resolve(process.argv[3] ?? 'FleetSeal_Demo_Waqas_Ahmad.mp4')
const tmp = join(dirname(out), '_video_tmp')
rmSync(tmp, { recursive: true, force: true })
mkdirSync(tmp, { recursive: true })

const CAP = `([kind, title, sub]) => {
  let el = document.getElementById('cr-cap');
  if (!el) { el = document.createElement('div'); el.id = 'cr-cap'; document.body.appendChild(el); }
  if (kind === 'none') { el.style.display = 'none'; return; }
  if (kind === 'card') {
    el.style.cssText = 'display:flex;position:fixed;inset:0;z-index:99999;background:linear-gradient(135deg,#12302b,#1f4a42 60%,#0f6b5c);color:#fff;flex-direction:column;align-items:center;justify-content:center;text-align:center;padding:60px;font-family:Inter Variable,Inter,sans-serif';
    el.innerHTML = '<div style="font-family:Archivo Variable,sans-serif;font-size:56px;font-weight:700;margin-bottom:22px">' + title + '</div><div style="font-size:25px;line-height:1.5;max-width:1150px;opacity:.94">' + sub + '</div>';
  } else {
    el.style.cssText = 'display:block;position:fixed;left:50%;bottom:22px;transform:translateX(-50%);z-index:99999;width:1180px;background:rgba(18,48,43,.96);color:#fff;padding:16px 26px;border-radius:14px;font-family:Inter Variable,Inter,sans-serif;box-shadow:0 10px 30px rgba(0,0,0,.35)';
    el.innerHTML = '<div style="font-size:17px;font-weight:600;color:#f2c230;margin-bottom:6px">' + title + '</div><div style="font-size:21px;line-height:1.45">' + sub + '</div>';
  }
}`

const browser = await chromium.launch({ executablePath: process.env.PW_CHROME, args: ['--lang=en-GB'], env: { ...process.env, LANGUAGE: 'en_GB', LANG: 'en_GB.UTF-8' } })
const page = await browser.newPage({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1.5, locale: 'en-GB' })
const frames = []
async function snap(kind, title, sub, hold) {
  await page.evaluate(`(${CAP})(${JSON.stringify([kind, title, sub])})`)
  await page.waitForTimeout(500)
  const p = join(tmp, `f${String(frames.length).padStart(3, '0')}.png`)
  await page.screenshot({ path: p })
  await page.evaluate(`(${CAP})(["none"])`)
  frames.push([p, hold])
}
const scrollTo = async (y) => { await page.evaluate((v) => window.scrollTo(0, v), y); await page.waitForTimeout(700) }

const see = async (loc, y = 90) => { await loc.evaluate((e, o) => window.scrollTo(0, e.getBoundingClientRect().top + window.scrollY - o), y); await page.waitForTimeout(700) }

const go = async (hash) => { await page.goto(base + hash); await page.waitForTimeout(900); await page.evaluate(() => window.scrollTo(0, 0)) }
const as = async (n) => { const w = page.getByTestId('who'); await w.selectOption({ label: await w.locator('option', { hasText: n }).innerText() }); await w.locator('option:checked').getByText(n).waitFor({ state: 'attached' }); await page.waitForTimeout(700) }
const run = async (label) => { const b = page.getByTestId('today'), old = await b.innerText(); await page.getByRole('button', { name: label }).click(); await page.waitForFunction((o) => document.querySelector('[data-testid=today]').textContent !== o, old, { timeout: 60000 }); await page.waitForTimeout(900) }
const sign = async (card) => { await card.getByRole('button', { name: 'Sign with my key' }).click(); await page.waitForTimeout(900) }

await page.goto(base)
await page.getByRole('button', { name: 'Enter as Ines Moreau' }).waitFor()
await snap('card', 'FleetSeal', 'Certificates, signed updates and vulnerability handling for trains that are often offline<br><br><span style="font-size:21px">A self-initiated demo by <b>Waqas Ahmad</b> for the University of Huddersfield and Petards KTP, ref R8290<br>Made-up trains. Real certificates, signatures and vulnerability data. Not approved for railway use.</span>', 7)
await page.getByRole('button', { name: 'Enter as Ines Moreau' }).click(); await page.getByTestId('trains').waitFor(); await page.waitForTimeout(900)
await snap('bar', '24 trains, some silent for weeks', 'Each mark is a contact. The green bar is how long the certificate lasts if the train stays away. T23 has been silent for 36 days and is at risk.', 10)
await as('Ravi Anand'); await go('#/certificates')
await snap('bar', 'How long should a certificate last?', 'On 400 made-up trains, a life for each train caused 2 lockouts in a year, with an average life of 66 days. One life for all needed 180 days to do about as well.', 11)
await page.getByRole('button', { name: "Use each train's own life" }).click(); await page.waitForTimeout(700)
await as('Ines Moreau'); await go('#/vulnerabilities')
await snap('bar', '948 findings, 22 to act on now', 'The parts list is matched offline to 69,000 real Debian records. Known attacks, likelihood and network exposure decide the order.', 10)
await go('#/releases')
await page.getByLabel('Product').selectOption('door'); await page.getByLabel(/add something else/).selectOption('safety_file')
await page.getByRole('button', { name: 'Prepare release' }).click(); await page.getByTestId('door-v2').waitFor(); await page.waitForTimeout(700)
await snap('bar', 'A security update may not touch the safety software', 'This build also replaces a file in the SIL 2 area, so it is blocked before anyone can sign it. The train makes the same check again.', 10)
await page.getByLabel('Product').selectOption('video'); await page.getByLabel(/add something else/).selectOption('none')
await page.getByRole('button', { name: 'Prepare release' }).click()
const card = page.getByTestId('video-v2'); await card.waitFor()
await as('Ravi Anand'); await sign(card)
await snap('bar', 'Two people sign, and neither of them built it', 'Releases use The Update Framework. One signature is not enough, on the server or on the train.', 8)
await as('Kate Osborne'); await sign(card); await run('Next week')
await snap('bar', 'One train goes first', 'Only when it is healthy does the release move on to six trains, then to all. Downloads continue where the last contact stopped.', 9)
await go('#/fleet'); await run('Next 30 days')
await snap('bar', 'A month later', 'Most trains have the fix and shorter certificates. Two trains that were already away lost their certificates, and the safety software is the same on every train.', 10)
await go('#/zones'); await page.getByRole('button', { name: /send commands/ }).click(); await page.waitForTimeout(700)
await snap('bar', 'New links are checked before they are built', 'Letting the security area send commands to the safety area sounds small. It also opens a path from the outside.', 8)
await go('#/attacks'); await page.getByRole('button', { name: /Run all/ }).click(); await page.getByTestId('two_keys').getByText('Got through').waitFor({ timeout: 60000 }); await page.waitForTimeout(700)
await snap('bar', '13 attacks on the real checks', '11 are stopped, including a stolen key, a copied certificate and a clock set back a year.', 8)
await see(page.getByTestId('power_cuts'), 140)
await snap('bar', 'And two that get through', 'If both release keys are stolen, the security area can be replaced. The safety software is still protected. The answer is to replace a key.', 10)
await go('#/evidence')
await snap('bar', 'Tested against outside references', 'The matching agrees with the live OSV service on five lists, three of them scans of public images. The limits are listed on the same page.', 8)
await snap('card', 'github.com/malikwaqas077/fleetseal', 'Python, FastAPI, X.509, python-tuf, CycloneDX, React, TypeScript<br>pytest, Playwright, Docker, CI<br><br><span style="font-size:21px">Live: waqas-thinkcentre-m91p.tail92ae0.ts.net/fleetseal<br><br>Waqas Ahmad</span>', 6)
await browser.close()

const list = frames.map(([p, d]) => `file '${p}'\nduration ${d}`).join('\n') + `\nfile '${frames.at(-1)[0]}'\n`
writeFileSync(join(tmp, 'list.txt'), list)
execFileSync('ffmpeg', ['-y', '-loglevel', 'error', '-f', 'concat', '-safe', '0', '-i', join(tmp, 'list.txt'),
  '-vf', 'scale=1920:1200:flags=lanczos,format=yuv420p', '-r', '25', '-c:v', 'libx264', '-crf', '20', '-movflags', '+faststart', out])
rmSync(tmp, { recursive: true, force: true })
console.log('wrote', out, frames.reduce((a, [, d]) => a + d, 0), 's')
