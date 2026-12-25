import { expect, test } from '@playwright/test';

const EXPECTED = [
  'https://csrc.nist.gov/pubs/fips/46-3/final',
  'https://doi.org/10.1007/3-540-47721-7_2',
  'https://doi.org/10.1007/978-3-642-13858-4_20',
  'https://doi.org/10.1109/c-m.1977.217750',
  'https://doi.org/10.1007/3-540-68697-5_18',
  'https://doi.org/10.1145/2976749.2978423',
  'https://doi.org/10.1137/0217022',
  'https://doi.org/10.1007/3-540-46877-3_12',
  'https://github.com/anthropics/crypto-notes/tree/a9d52cd52f439085d5bcb306a8c318cd258878e9/notes/000104-six-round-feistel-ideal-cipher',
] as const;

test('Further reading is visible outside main with pinned sources and matching DOI text', async ({ page }) => {
  await page.goto('.');
  const section = page.locator('#further-reading');
  await expect(section).toBeVisible();
  await expect(page.locator('main #further-reading')).toHaveCount(0);
  await expect(section.getByRole('heading', { name: 'Further reading' })).toBeVisible();
  await expect(section.locator('li')).toHaveCount(9);
  expect(await section.locator('li > a').evaluateAll((links) => links.map((link) => (link as HTMLAnchorElement).href))).toEqual(EXPECTED);
  for (const link of await section.locator('a[href^="https://doi.org/"]').all()) {
    const href = await link.getAttribute('href');
    await expect(link).toHaveText(`doi:${href!.replace('https://doi.org/', '')}`);
  }

  await page.getByRole('tab', { name: /Challenge/ }).click();
  await expect(section).toBeVisible();
});

test('the old reading address still lands on Further reading, clear of the sticky header', async ({ page }) => {
  await page.goto('./#lecture-reading');
  await expect(page).toHaveURL(/#further-reading$/);
  const section = page.locator('#further-reading');
  await expect(section).toBeInViewport();
  const header = await page.locator('.cl-topbar').boundingBox();
  await expect.poll(async () => (await section.boundingBox())!.y).toBeGreaterThanOrEqual(header!.y + header!.height);
});
