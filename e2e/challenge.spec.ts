import { readFileSync } from 'node:fs';
import { expect, test, type Page } from '@playwright/test';

const SOLUTION = readFileSync(new URL('../python/solutions/meet_in_the_middle.py', import.meta.url), 'utf8');
const NEGATIVE = `def recover(oracle) -> tuple[int, int]:
    oracle.info()
    return (0, 0)
`;
// The control: the solution with its key idea removed. The backward step encrypts
// instead of decrypting, so the two searches never meet and no candidate is found.
const CONTROL = SOLUTION.replace('oracle.decrypt(', 'oracle.encrypt(');

async function enter(page: Page): Promise<void> {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('./#challenge');
  await expect(page.locator('#student-code')).toBeVisible({ timeout: 180_000 });
}

async function runBatch(page: Page, source: string, trials: number): Promise<number> {
  await page.locator('#student-code').fill(source);
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 240_000 });
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

test.describe('Python double-DES key-recovery Challenge', () => {
  test.setTimeout(360_000);

  test('uses the standard entry, final tab, lazy runtime, deep links and shared release', async ({ page }) => {
    const pyodideRequests: string[] = [];
    page.on('request', (request) => {
      if (request.url().includes('/pyodide/')) pyodideRequests.push(request.url());
    });
    await page.goto('.');
    await expect(page.locator('.cl-hero + .challenge-callout a')).toHaveText(
      '🎯 Challenge — write your own attack in Python and measure it →',
    );
    await expect(page.getByRole('tab').last()).toHaveText(/Challenge/);
    await expect(page.locator('#further-reading')).toBeVisible();
    await expect(page.locator('main #further-reading')).toHaveCount(0);
    expect(pyodideRequests).toEqual([]);

    for (const anchor of ['student-adversary', 'attack-challenge', 'challenge']) {
      await page.goto(`./#${anchor}`);
      await expect(page).toHaveURL(/#challenge$/);
      await expect(page.getByRole('tab', { name: /Challenge/ })).toHaveAttribute('aria-selected', 'true');
      await expect(page.locator('#student-code')).toBeVisible({ timeout: 180_000 });
    }
    await expect(page.locator('#challenge h2').first()).toHaveText('Challenge');
    await expect(page.locator('.challenge-kind')).toHaveText('Recover');
    await expect(page.locator('.challenge-level')).toHaveText('Intermediate');
    await expect(page.locator('#challenge')).toHaveAttribute('data-language', 'python');
    await expect(page.locator('input[name="student-language"]')).toHaveCount(0);
    await expect(page.locator('#student-code')).toHaveValue(/^def recover\(oracle\) -> tuple\[int, int\]:/);
    // The shared quick reference says that recover returns bytes; here it returns two key numbers.
    await expect(page.locator('#student-python-reference')).toContainText('return (17, 203)');
    await expect(page.locator('#student-python-reference')).not.toContainText('recover returns bytes');
    await expect(page.locator('#student-python-reference')).not.toContainText('byte format on the card');
    await expect(page.locator('#student-output')).toHaveAttribute('aria-label', 'Printed text of the last game');
    await expect(page.locator('#student-output')).not.toHaveAttribute('aria-labelledby', /./);
    expect(
      await page.locator('[data-challenge-part]').evaluateAll((nodes) =>
        nodes.map((node) => (node as HTMLElement).dataset.challengePart),
      ),
    ).toEqual(['title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit']);
    await expect(page.locator('#student-python-kit a')).toHaveAttribute('href', 'feistel-forge-python-kit.zip');
    await expect(page.locator('#challenge')).toHaveAttribute('data-runner-release', '2026.12.10.1');
    expect(pyodideRequests).toEqual([]);
  });

  test('the meet-in-the-middle program recovers every pair and the controls never win', async ({ page }) => {
    await enter(page);
    // Theory: every game has exactly one key pair that explains both known pairs, and the
    // solution finds it with 514 of the 520 queries, so it wins all 10.
    expect(await runBatch(page, SOLUTION, 10)).toBe(10);
    await expect(page.locator('#student-trial')).toContainText('Your program used 514 of 520 queries.');
    const firstId = await page.locator('#student-state').getAttribute('data-run-id');
    // Without the meeting step no candidate appears and the program returns (0, 0), which
    // always loses because K1 and K2 are different keys.
    expect(CONTROL).not.toBe(SOLUTION);
    expect(await runBatch(page, CONTROL, 10)).toBe(0);
    await expect(page.locator('#student-trial')).toContainText('do not turn the first known plaintext');
    expect(await runBatch(page, NEGATIVE, 10)).toBe(0);
    expect(await page.locator('#student-state').getAttribute('data-run-id')).not.toBe(firstId);
    await expect(page.locator('#student-stat-explanation')).toContainText('the share of fresh games');
  });

  test('edits retire results, no-op events preserve them, reruns are fresh and duplicates are ignored', async ({ page }) => {
    await enter(page);
    await page.locator('#student-code').fill(NEGATIVE);
    await page.locator('#student-trials').fill('10');
    await page.locator('#student-run').click();
    await page.locator('#student-run').dispatchEvent('click');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 240_000 });
    const first = await page.locator('#student-state').getAttribute('data-run-id');
    await expect(page.locator('#student-batches-attempted')).toHaveText('1');
    await page.locator('#student-code').dispatchEvent('input');
    await page.locator('#student-trials').dispatchEvent('input');
    await expect(page.locator('#student-state')).toHaveAttribute('data-run-id', first!);
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 240_000 });
    expect(await page.locator('#student-state').getAttribute('data-run-id')).not.toBe(first);
    await expect(page.locator('#student-batches-attempted')).toHaveText('2');
    await page.locator('#student-code').fill(`${NEGATIVE}\n# changed\n`);
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'retired');
    await expect(page.locator('#student-state')).toContainText('Run again');
  });

  test('wrong schemas, over-budget calls and student exceptions fail closed with their cause', async ({ page }) => {
    await enter(page);
    const sources: readonly [string, string][] = [
      ['def recover(oracle) -> tuple[int, int]:\n    return bytes(16)\n', 'must return two key numbers (k1, k2)'],
      ['def recover(oracle) -> tuple[int, int]:\n    oracle.encrypt(bytes(8), bytes(8))\n    return (0, 1)\n', 'you send key numbers, not key bytes'],
      ['def recover(oracle) -> tuple[int, int]:\n    oracle.decrypt(5, bytes(7))\n    return (0, 1)\n', 'the block must be exactly 8 bytes'],
      [`def recover(oracle) -> tuple[int, int]:
    every = list(range(256))
    for _ in range(3):
        oracle.encrypt(every, bytes(8))
    return (0, 1)
`, 'Over budget: this game allows 520 queries in total'],
      [`def recover(oracle) -> tuple[int, int]:
    try:
        oracle.encrypt(300, bytes(8))
    except Exception:
        pass
    return (0, 1)
`, 'a key number is a whole number from 0 to 255'],
      ["def recover(oracle) -> tuple[int, int]:\n    raise ValueError('student boom')\n", 'student boom'],
    ];
    for (const [source, message] of sources) {
      await page.locator('#student-code').fill(source);
      await page.locator('#student-run').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 240_000 });
      await expect(page.locator('#student-state')).toContainText(message);
      await expect(page.locator('#student-completed')).toHaveText('0');
    }
  });

  test('lists, tuples and whole floats are read as in the kit', async ({ page }) => {
    await enter(page);
    // As in python/fixtures/decisions.json: (k, block), k as a list, 3.0 as 3, and a list as the answer.
    const source = `def recover(oracle) -> tuple[int, int]:
    first = oracle.info()["pairs"][0]
    one = oracle.encrypt((5, first["plaintext"]))
    many = oracle.encrypt([5.0, 6], list(first["plaintext"]))
    assert many[0] == one and len(many) == 2
    return [0, 1.0]
`;
    expect(await runBatch(page, source, 10)).toBe(0);
    await expect(page.locator('#student-trial')).toContainText('Wrong key numbers');
  });

  test('timeout terminates the worker and a later run starts clean', async ({ page }) => {
    await enter(page);
    await page.locator('#student-code').fill('def recover(oracle) -> tuple[int, int]:\n    while True:\n        pass\n');
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 });
    await expect(page.locator('#student-state')).toContainText('time limit');
    expect(await runBatch(page, NEGATIVE, 10)).toBe(0);
  });

  test('runtime-load failure names the cause, links the kit, and later recovers', async ({ page }) => {
    await page.route('**/pyodide/**', (route) => route.fulfill({ status: 404, body: 'gone' }));
    await enter(page);
    await page.locator('#student-code').fill(NEGATIVE);
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 60_000 });
    await expect(page.locator('#student-state')).toContainText('Python could not be loaded');
    await expect(page.locator('#student-python-fallback a')).toHaveAttribute('href', 'feistel-forge-python-kit.zip');
    await page.unroute('**/pyodide/**');
    expect(await runBatch(page, NEGATIVE, 10)).toBe(0);
  });

  test('sharing stores only code, rejects oversized source and never auto-runs imported code', async ({ page, context }) => {
    await enter(page);
    await page.locator('#student-code').fill(`# ${'x'.repeat(9000)}\n${NEGATIVE}`);
    await page.locator('#student-share').click();
    await expect(page.locator('#student-share-status')).toContainText('too long to share as a link');

    await page.locator('#student-code').fill(NEGATIVE);
    await page.locator('#student-share').click();
    const link = await page.locator('#student-share-link').inputValue();
    const url = new URL(link);
    expect(url.search).toBe('');
    expect(url.hash.startsWith('#share=')).toBe(true);
    const second = await context.newPage();
    const requests: string[] = [];
    second.on('request', (request) => requests.push(request.url()));
    await second.goto(link);
    await expect(second.locator('#student-code')).toHaveValue(NEGATIVE);
    await expect(second.locator('#student-share-status')).toContainText('It has not been run');
    await expect(second.locator('#student-attempted')).toHaveText('0');
    expect(requests.some((request) => request.includes('share='))).toBe(false);
    expect(requests.some((request) => request.includes('/pyodide/'))).toBe(false);
    await second.close();
  });
});
