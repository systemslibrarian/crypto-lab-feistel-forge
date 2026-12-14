import { expect, test } from '@playwright/test';

const EXPECTED = [
  'https://csrc.nist.gov/pubs/fips/46-3/final',
  'https://doi.org/10.1109/c-m.1977.217750',
  'https://eprint.iacr.org/2016/798',
  'https://doi.org/10.1137/0217022',
] as const;

test('Further reading is visible outside main with pinned sources and matching DOI text', async ({ page }) => {
  await page.goto('.');
  const section = page.locator('#lecture-reading');
  await expect(section).toBeVisible();
  await expect(page.locator('main #lecture-reading')).toHaveCount(0);
  await expect(section.getByRole('heading', { name: 'Further reading' })).toBeVisible();
  await expect(section.locator('li')).toHaveCount(4);
  expect(await section.locator('li > a').evaluateAll((links) => links.map((link) => (link as HTMLAnchorElement).href))).toEqual(EXPECTED);
  for (const link of await section.locator('a[href^="https://doi.org/"]').all()) {
    const href = await link.getAttribute('href');
    await expect(link).toHaveText(`doi:${href!.replace('https://doi.org/', '')}`);
  }

  await page.getByRole('tab', { name: /Challenge/ }).click();
  await expect(section).toBeVisible();
});
