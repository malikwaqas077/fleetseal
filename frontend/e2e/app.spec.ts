import AxeBuilder from '@axe-core/playwright'
import { expect, test, type Page } from '@playwright/test'

const as = async (page: Page, name: string) => {
  if (await page.getByTestId('who').count()) { await page.getByTestId('who').selectOption({ label: await page.getByTestId('who').locator('option', { hasText: name }).innerText() }); await expect(page.getByTestId('who').locator('option:checked')).toContainText(name) }
  else { await page.goto('./'); await page.getByRole('button', { name: `Enter as ${name}` }).click(); await expect(page.getByTestId('who')).toBeVisible() }
}
const open = async (page: Page, p: string) => { await page.goto(`./#/${p}`); await expect(page.getByRole('heading', { level: 1 })).toBeVisible() }
const wait = async (page: Page, button: string) => { const b = page.getByTestId('today'), old = await b.innerText(); await page.getByRole('button', { name: button }).click(); await expect(b).not.toHaveText(old, { timeout: 30_000 }); await expect(page.getByRole('button', { name: button })).toBeEnabled() }

test('a fix goes from finding to every stage, signed by two people', async ({ page }) => {
  await as(page, 'Ines Moreau')
  await open(page, 'releases')
  await page.getByRole('button', { name: 'Prepare release' }).click()
  const card = page.getByTestId('video-v2')
  await expect(card.getByTestId('impact')).toContainText('Stays on the security side')
  await expect(card.getByRole('button', { name: 'Sign with my key' })).toHaveCount(0)
  await as(page, 'Ravi Anand')
  await card.getByRole('button', { name: 'Sign with my key' }).click()
  await expect(card).toContainText('Ravi Anand signed')
  await expect(card.getByTestId('stages')).toHaveCount(0)
  await as(page, 'Kate Osborne')
  await card.getByRole('button', { name: 'Sign with my key' }).click()
  await expect(card.getByTestId('stages')).toContainText('0 of 1 updated')
  await wait(page, 'Next 30 days')
  await expect(card).toContainText('Moving to 24 trains')
  const [file] = await Promise.all([page.waitForEvent('download'), card.getByRole('button', { name: 'Signed evidence file' }).click()])
  expect(file.suggestedFilename()).toMatch(/evidence\.json$/)
  await open(page, 'fleet')
  await expect(page.getByTestId('figures')).toContainText('24 of 24')
})

test('a change to the safety software is blocked, and a faulty one stops after one train', async ({ page }) => {
  await as(page, 'Ines Moreau')
  await open(page, 'releases')
  await page.getByLabel('Product').selectOption('door')
  await page.getByLabel(/add something else/).selectOption('safety_file')
  await page.getByRole('button', { name: 'Prepare release' }).click()
  await expect(page.getByTestId('door-v2').getByTestId('impact')).toContainText('safety/door_logic.bin')
  await page.getByLabel(/add something else/).selectOption('fault')
  await page.getByRole('button', { name: 'Prepare release' }).click()
  const card = page.getByTestId('door-v3')
  await expect(card).toBeVisible()
  for (const n of ['Ravi Anand', 'Kate Osborne']) { await as(page, n); await card.getByRole('button', { name: 'Sign with my key' }).click(); await expect(card).toContainText(`${n} signed`) }
  await wait(page, 'Next week')
  await expect(card).toContainText('Stopped automatically')
})

test('the safety engineer decides on a release close to the limit', async ({ page }) => {
  await as(page, 'Ines Moreau')
  await open(page, 'releases')
  await page.getByLabel(/add something else/).selectOption('cpu')
  await page.getByRole('button', { name: 'Prepare release' }).click()
  const card = page.getByTestId('video-v2')
  await expect(card).toContainText('The safety engineer must decide')
  await as(page, 'Tom Bielik')
  await card.getByLabel('Your finding').fill('Timing measured, enough room left')
  await card.getByRole('button', { name: 'Accept', exact: true }).click()
  await expect(card).toContainText('Waiting for signatures')
})

test('replacing one key defeats the two-key attack', async ({ page }) => {
  test.setTimeout(120_000)
  await as(page, 'Ravi Anand')
  await open(page, 'attacks')
  await page.getByRole('button', { name: /Run all/ }).click()
  await expect(page.getByTestId('score')).toContainText('11 stopped, 2 got through', { timeout: 60_000 })
  await open(page, 'releases')
  await page.getByRole('button', { name: "Replace Ravi's key" }).click()
  await expect(page.getByText('A second person must confirm')).toBeVisible()
  await as(page, 'Kate Osborne')
  await page.getByRole('button', { name: 'Confirm the new key' }).click()
  await expect(page.getByText('Trains follow the change')).toBeVisible()
  await open(page, 'attacks')
  await page.getByRole('button', { name: 'Run: Steal both release keys', exact: true }).click()
  await expect(page.getByTestId('two_keys')).toContainText('1/2 keys')
})

test('a stolen device is refused, then let back in with a one-time code', async ({ page }) => {
  await as(page, 'Dana Whitfield')
  await open(page, 'train/T01')
  const d = page.getByTestId('T01-video')
  await d.getByLabel('Reason to cancel').fill('Recorder stolen')
  await d.getByRole('button', { name: 'Cancel certificate' }).click()
  await wait(page, 'Next week')
  await expect(d).toContainText('This certificate has been cancelled')
  await d.getByRole('button', { name: 'Approve a one-time code' }).click()
  await expect(d).toContainText('It works once')
  await wait(page, 'Next week')
  await expect(d).toContainText('Back in service')
})

test('findings can be claimed as not affected, with a second person', async ({ page }) => {
  await as(page, 'Ines Moreau')
  await open(page, 'vulnerabilities')
  const count = async () => parseInt(await page.getByTestId('groups').getByRole('button', { name: /Act now/ }).innerText())
  const before = await count()
  await page.getByRole('button', { name: 'Not affected?' }).first().click()
  await page.getByLabel('What did you check?').fill('We never call this function')
  await page.getByRole('button', { name: 'Send for approval' }).click()
  await as(page, 'Ravi Anand')
  await page.getByTestId('claims').getByRole('button', { name: 'Approve' }).click()
  await expect.poll(count).toBe(before - 1)
})

test('any scanner file can be checked, and bad files are explained', async ({ page }) => {
  await as(page, 'Ines Moreau')
  await open(page, 'vulnerabilities')
  const pick = (name: string, body: string) => page.getByLabel('Choose a file').setInputFiles({ name, mimeType: 'application/json', buffer: Buffer.from(body) })
  await pick('x.json', '{"hello": 1}')
  await expect(page.getByRole('alert')).toContainText('not a CycloneDX')
  await pick('real.json', JSON.stringify({ bomFormat: 'CycloneDX', components: [{ type: 'library', purl: 'pkg:deb/debian/libcurl4@7.88.1-10?distro=debian-12.0&upstream=curl' }] }))
  await expect(page.getByTestId('checked')).toContainText('CVE-2023-38545')
  await expect(page.getByTestId('checked')).toContainText('treated as if they do')
})

test('the certificate rule and the zones react', async ({ page }) => {
  await as(page, 'Ravi Anand')
  await open(page, 'certificates')
  await page.getByRole('button', { name: "Use each train's own life" }).click()
  await expect(page.getByTestId('policy')).toContainText("each train's own life")
  await open(page, 'zones')
  await expect(page.getByTestId('zone-result')).toContainText('follows both rules')
  await page.getByRole('button', { name: /send commands to the safety area/ }).click()
  await expect(page.getByTestId('zone-result')).toContainText('Nothing may send into the safety area')
})

test('a first visit always gets one private copy', async ({ browser }) => {
  for (let i = 0; i < 6; i++) {
    const page = await (await browser.newContext()).newPage()
    await as(page, 'Dana Whitfield')
    await expect(page.getByTestId('trains')).toBeVisible()
    await page.context().close()
  }
})

const PAGES = ['', 'fleet', 'train/T23', 'certificates', 'vulnerabilities', 'releases', 'zones', 'attacks', 'audit', 'evidence']
for (const [name, width] of [['desktop', 1440], ['phone', 390]] as const) {
  test(`every page is accessible and fits on a ${name}`, async ({ page }) => {
    await page.setViewportSize({ width, height: 860 })
    await as(page, 'Ravi Anand')
    for (const p of PAGES) {
      await open(page, p)
      await page.waitForTimeout(500)
      expect(await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth), `${p} is too wide`).toBeLessThanOrEqual(0)
      const r = await new AxeBuilder({ page }).analyze()
      expect(r.violations.map((v) => `${p}: ${v.id} ${v.nodes[0].target}`)).toEqual([])
    }
  })
}
