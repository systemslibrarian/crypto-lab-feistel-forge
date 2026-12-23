import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

import {
  ANSWER_RULE,
  CHALLENGE_KEY_BITS,
  CHALLENGE_PUBLIC_LIMIT,
  CHALLENGE_QUERY_BUDGET,
  FIRST_PAIR_FAILS,
  LOSS_TITLE,
  SECOND_PAIR_FAILS,
  WIN_TITLE,
} from './challenge/feistel-recovery';

const kit = resolve('python');
const read = (path: string): string => readFileSync(resolve(kit, path), 'utf8');

// The kit's tests need Python 3.10 or newer and nothing else. Where Python is
// missing, the last test below is reported as skipped.
const python = spawnSync('python3', ['-c', 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)'], { encoding: 'utf8' });
const pythonReady = !python.error && python.status === 0;

describe('take-home Python kit', () => {
  it('puts the same helpers in scope as the page', () => {
    expect(read('labkit/helpers.py')).toBe(
      readFileSync(resolve('node_modules/crypto-lab-hidden-bit/python/labkit/helpers.py'), 'utf8'),
    );
  });

  it('states the same limits and the same words as the page game', () => {
    const game = read('oracle.py');
    expect(game).toContain(`KEY_BITS = ${CHALLENGE_KEY_BITS}\n`);
    expect(game).toContain(`QUERY_BUDGET = ${CHALLENGE_QUERY_BUDGET}\n`);
    expect(game).toContain(`PUBLIC_LIMIT = ${CHALLENGE_PUBLIC_LIMIT}\n`);
    for (const text of [WIN_TITLE, LOSS_TITLE, FIRST_PAIR_FAILS]) expect(game).toContain(text);
    // Long texts are split over two Python lines; compare them without the line breaks.
    const joined = game.replace(/"\s*\n\s*(f?)"/g, '');
    expect(joined).toContain(SECOND_PAIR_FAILS);
    expect(joined.replace('{KEY_COUNT - 1}', '255')).toContain(ANSWER_RULE);
  });

  it.skipIf(!pythonReady)('passes its own tests (python -m unittest)', () => {
    const run = spawnSync('python3', ['-m', 'unittest', 'discover', '-s', 'tests'], {
      cwd: kit, encoding: 'utf8', timeout: 240_000, env: { ...process.env, PYTHONDONTWRITEBYTECODE: '1' },
    });
    const summary = run.stderr.trim().split('\n').slice(-3).join(' | ');
    console.log(`python kit: ${summary}`);
    expect(run.status, run.stderr.slice(-3000)).toBe(0);
  }, 300_000);
});
