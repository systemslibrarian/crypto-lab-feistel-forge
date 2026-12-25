import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

/**
 * The Further reading list lives in src/reading.json. scripts/reading-sync.mjs writes it into the static
 * section in index.html and into the README; `npm run reading:write` rewrites both from the data.
 *
 * Each entry's label names the exhibits (tabs) that draw on the source, and its note has one
 * "Exhibit: why" part per exhibit, in the same order. A label drops a tab name's closing question mark
 * ("How Many Rounds"), because the generated list puts a full stop after the label.
 */

interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  readonly officialSource?: string;
  readonly linkLabel?: string;
  readonly noDoiReason?: string;
  readonly catalogId: string;
  readonly checkedUtc: string;
  readonly note: string;
}

const read = (path: string): string => readFileSync(new URL(path, import.meta.url), 'utf8');
const records = JSON.parse(read('./reading.json')) as ReadingRecord[];
const html = read('../index.html');

// The tab names on the page, read after any aria-hidden number span inside a tab.
const tabNames = [...html.matchAll(/<button[^>]*role="tab"[^>]*>(?:<span[^>]*aria-hidden="true"[^>]*>[^<]*<\/span>)?\s*([^<]+)<\/button>/g)].map(
  (m) => m[1].trim(),
);
const tabFor = (name: string): string | undefined => tabNames.find((tab) => tab === name || tab === `${name}?`);
const exhibitsOf = (record: ReadingRecord): string[] => record.label.split(', ');

const START = '<!-- BEGIN GENERATED FURTHER READING -->';
const END = '<!-- END GENERATED FURTHER READING -->';
function between(text: string): string {
  const a = text.indexOf(START);
  const b = text.indexOf(END);
  if (a < 0 || b < a) throw new Error(`markers ${START} … ${END} not found`);
  return text.slice(a + START.length, b);
}
const escape = (value: string): string =>
  value.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);

describe('Feistel Forge Further reading data', () => {
  it('pins the reviewed catalog records and verified identifiers, in reading order', () => {
    expect(records.map(({ catalogId }) => catalogId)).toEqual([
      'CL18891',
      'CM734',
      'CL23266',
      'CL18214',
      'CL16139',
      'EP2016-0798',
      'CL19015',
      'CM529',
      'none',
    ]);
    expect(records.map(({ doi }) => doi)).toEqual([
      null,
      '10.1007/3-540-47721-7_2',
      '10.1007/978-3-642-13858-4_20',
      '10.1109/c-m.1977.217750',
      '10.1007/3-540-68697-5_18',
      '10.1145/2976749.2978423',
      '10.1137/0217022',
      '10.1007/3-540-46877-3_12',
      null,
    ]);
    for (const record of records) expect(record.checkedUtc).toMatch(/^\d{4}-\d{2}-\d{2}$/);
  });

  it('names only real exhibit tabs, with a note for each, in first-use order', () => {
    expect(tabNames).toHaveLength(8);
    expect(html).toContain('id="challenge"');
    const firstTab: number[] = [];
    for (const record of records) {
      const names = exhibitsOf(record);
      let from = 0;
      for (const name of names) {
        const tab = tabFor(name);
        expect(tab, `${record.label} names a tab`).toBeDefined();
        const id = html.match(
          new RegExp(`data-panel="([a-z0-9-]+)"[^>]*>(?:<span[^>]*>[^<]*</span>)?\\s*${tab!.replace(/[?]/g, '\\?')}</button>`),
        )?.[1];
        expect(id, `${tab} has a panel`).toBeDefined();
        expect(html).toContain(`id="panel-${id}"`);
        const start = record.note.indexOf(`${tab}: `, from);
        expect(start, `${record.label}: no note for ${tab}`).toBeGreaterThanOrEqual(0);
        from = start + 1;
      }
      firstTab.push(tabNames.indexOf(tabFor(names[0])!));
    }
    // First-use order: the list follows the tabs, by the first exhibit that draws on each source.
    expect(firstTab).toEqual([...firstTab].sort((a, b) => a - b));
  });

  it('keeps decimal DOI text in links, not note prose, and each source without a DOI says why', () => {
    const section = between(html);
    for (const record of records) {
      expect(record.note).not.toMatch(/\d+\.\d+/);
      if (record.doi) {
        expect(section).toContain(`href="https://doi.org/${record.doi}"`);
        expect(section).toContain(`>doi:${record.doi}</a>`);
      } else {
        expect(record.officialSource).toMatch(/^https:\/\//);
        expect(record.linkLabel).toBe('Official source (no DOI)');
        expect(record.noDoiReason?.length).toBeGreaterThan(20);
      }
    }
  });

  it('keeps the Challenge card note on a listed source, with no DOI text in its prose', () => {
    const challenge = read('./student-challenge.ts');
    const note = challenge.match(/'Read: ([^']+)'/)?.[1];
    expect(note).toBeDefined();
    expect(note).not.toMatch(/\d+\.\d+/);
    const href = challenge.match(/href: '(https:\/\/doi\.org\/[^']+)'/)?.[1];
    const listed = records.find((record) => record.doi && href === `https://doi.org/${record.doi}`);
    expect(listed?.label.split(', ')).toContain('Challenge');
    expect(note).toContain(listed!.citation.replace(/\.$/, ''));
  });
});

describe('Feistel Forge Further reading copies', () => {
  it('index.html and the README carry the generated list', () => {
    expect(() =>
      execFileSync('node', [new URL('../scripts/reading-sync.mjs', import.meta.url).pathname, 'check'], { stdio: 'pipe' }),
    ).not.toThrow();
    const section = between(html);
    const readme = between(read('../README.md'));
    for (const record of records) {
      expect(section).toContain(escape(record.citation));
      expect(readme).toContain(record.citation);
    }
  });
});
