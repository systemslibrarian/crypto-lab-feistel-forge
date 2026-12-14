import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import { readingEntries, renderReadingSection } from 'crypto-lab-hidden-bit/experiments';

import { READING_DATA } from './reading';

describe('Feistel Forge Further reading data', () => {
  it('pins the four reviewed catalog records and verified identifiers', () => {
    expect(Object.values(READING_DATA.papers).map(({ library }) => library)).toEqual([
      'CL18891',
      'CL18214',
      'EP2016-0798',
      'CL19015',
    ]);
    expect(Object.values(READING_DATA.papers).map((paper) => 'doi' in paper ? paper.doi : null)).toEqual([
      null,
      '10.1109/c-m.1977.217750',
      null,
      '10.1137/0217022',
    ]);
  });

  it('names only real exhibit ids and renders pinned first-use order', () => {
    const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
    for (const id of Object.keys(READING_DATA.exhibits).filter((id) => id !== 'challenge')) {
      expect(html).toContain(`id="panel-${id}"`);
    }
    expect(html).toContain('id="challenge"');
    expect(readingEntries(READING_DATA, [
      'round', 'circuit', 'mitm', 'sweet32', 'rounds', 'challenge',
    ]).map(({ paper }) => paper.library)).toEqual([
      'CL18891',
      'CL18214',
      'EP2016-0798',
      'CL19015',
    ]);
  });

  it('keeps decimal DOI text in links, not card-note prose', () => {
    const markup = renderReadingSection(READING_DATA);
    expect(markup).toContain('doi:10.1109/c-m.1977.217750');
    expect(markup).toContain('doi:10.1137/0217022');
    for (const notes of Object.values(READING_DATA.exhibits)) {
      for (const note of notes) expect(note.why).not.toMatch(/\d+\.\d+/);
    }
  });
});
