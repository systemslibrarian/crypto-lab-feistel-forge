import { readFileSync } from 'node:fs';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { keyFromIndex } from '../attacks/complement';
import { doubleDesEncrypt } from '../attacks/mitm';
import { bytesEqual, toHex } from '../des/bytes';
import { decryptBlock, encryptBlock } from '../des/des';
import {
  ANSWER_RULE,
  bothPairsMatch,
  CHALLENGE_KEY_BITS,
  CHALLENGE_KEY_COUNT,
  CHALLENGE_PUBLIC_LIMIT,
  CHALLENGE_QUERY_BUDGET,
  createFeistelRecoveryChallenge,
  explainResult,
  FIRST_PAIR_FAILS,
  freshSample,
  keyNumberRule,
  LOSS_TITLE,
  queryCost,
  readAnswer,
  readCall,
  SECOND_PAIR_FAILS,
  WIN_TITLE,
  winDetail,
  type FeistelRecoveryPlatform,
  type FeistelRecoverySample,
} from './feistel-recovery';

interface Fixture {
  id: string;
  base: string;
  key_bits: number;
  k1_index: number;
  k2_index: number;
  k1: string;
  k2: string;
  pairs: readonly { plaintext: string; ciphertext: string }[];
}

const fixtureFile = JSON.parse(
  readFileSync(new URL('../../python/fixtures/oracle-fixtures.json', import.meta.url), 'utf8'),
) as {
  published_single_des: { key: string; plaintext: string; ciphertext: string };
  cases: Fixture[];
};

const decisions = JSON.parse(
  readFileSync(new URL('../../python/fixtures/decisions.json', import.meta.url), 'utf8'),
) as {
  answers: { wire: string; accept: boolean; message?: string }[];
  calls: { method: 'encrypt' | 'decrypt'; wire: string; accept: boolean; message?: string }[];
};

/** The page's own reading of a runner message: bytes travel as {"__bytes__": hex}. */
function fromWire(text: string): unknown {
  const revive = (item: unknown): unknown => {
    if (Array.isArray(item)) return item.map(revive);
    if (item && typeof item === 'object') {
      const record = item as Record<string, unknown>;
      const keys = Object.keys(record);
      if (keys.length === 1 && keys[0] === '__bytes__') return hex(record.__bytes__ as string);
      return Object.fromEntries(keys.map((key) => [key, revive(record[key])]));
    }
    return item;
  };
  return revive(JSON.parse(text));
}

function hex(value: string): Uint8Array {
  return Uint8Array.from(value.match(/../g) ?? [], (byte) => Number.parseInt(byte, 16));
}

function platform(fixture: Fixture): FeistelRecoveryPlatform {
  return {
    sample: (): FeistelRecoverySample => ({
      base: hex(fixture.base),
      k1Index: fixture.k1_index,
      k2Index: fixture.k2_index,
      plaintexts: [hex(fixture.pairs[0]!.plaintext), hex(fixture.pairs[1]!.plaintext)],
    }),
  };
}

const ALL_KEYS = Array.from({ length: CHALLENGE_KEY_COUNT }, (_, index) => index);

type Game = ReturnType<typeof createFeistelRecoveryChallenge>;
type Info = {
  key_bits: number;
  key_count: number;
  query_budget: number;
  pairs: readonly { plaintext: Uint8Array; ciphertext: Uint8Array }[];
};

/** Meet in the middle through the oracle. With meet = false the backward step is an
 * encryption instead of a decryption: the control, with the key idea removed. */
async function recover(game: Game, meet = true): Promise<readonly [number, number]> {
  const info = (await game.oracles.info(undefined)) as Info;
  const [first, second] = info.pairs;
  const forward = (await game.oracles.encrypt([ALL_KEYS, first!.plaintext])) as Uint8Array[];
  const table = new Map<string, number[]>();
  forward.forEach((middle, k1) => table.set(toHex(middle), [...(table.get(toHex(middle)) ?? []), k1]));
  const backward = (await game.oracles[meet ? 'decrypt' : 'encrypt']!([ALL_KEYS, first!.ciphertext])) as Uint8Array[];
  for (const [k2, middle] of backward.entries()) {
    for (const k1 of table.get(toHex(middle)) ?? []) {
      const inner = (await game.oracles.encrypt([k1, second!.plaintext])) as Uint8Array;
      const outer = (await game.oracles.encrypt([k2, inner])) as Uint8Array;
      if (bytesEqual(outer, second!.ciphertext)) return [k1, k2];
    }
  }
  return [0, 0];
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('Feistel Forge 2DES key-recovery Challenge contract', () => {
  it('pins the reduced space, query budget, public limit and the published single-DES vector', () => {
    expect(CHALLENGE_KEY_BITS).toBe(8);
    expect(CHALLENGE_KEY_COUNT).toBe(256);
    expect(CHALLENGE_QUERY_BUDGET).toBe(520);
    expect(CHALLENGE_PUBLIC_LIMIT).toBe(2);
    const vector = fixtureFile.published_single_des;
    expect(toHex(encryptBlock(hex(vector.key), hex(vector.plaintext)))).toBe(vector.ciphertext);
    expect(toHex(decryptBlock(hex(vector.key), hex(vector.ciphertext)))).toBe(vector.plaintext);
  });

  it.each(fixtureFile.cases)('reproduces the independent $id key and 2DES fixtures', (fixture) => {
    const base = hex(fixture.base);
    const k1 = keyFromIndex(fixture.k1_index, fixture.key_bits, base);
    const k2 = keyFromIndex(fixture.k2_index, fixture.key_bits, base);
    expect(toHex(k1)).toBe(fixture.k1);
    expect(toHex(k2)).toBe(fixture.k2);
    for (const pair of fixture.pairs) {
      expect(toHex(doubleDesEncrypt(k1, k2, hex(pair.plaintext)))).toBe(pair.ciphertext);
    }
  });

  it.each(fixtureFile.cases)('accepts an independently searched $id key-number pair', async (fixture) => {
    const game = createFeistelRecoveryChallenge(platform(fixture));
    const answer = await recover(game);
    expect(answer).toEqual([fixture.k1_index, fixture.k2_index]);
    const result = await game.finish(game.parseResult([...answer]));
    expect(result.won).toBe(true);
    expect(result.title).toBe(WIN_TITLE);
    expect(result.detail).toBe(winDetail(514));
    expect(result.record).toEqual({
      returned_key_numbers: [fixture.k1_index, fixture.k2_index],
      pair_one_match: true,
      pair_two_match: true,
      key_bits_per_side: 8,
      queries_used: 514,
      query_budget: 520,
    });
    // One call carries many key numbers, so the transcript stays short.
    expect(result.queries.map(({ method }) => method)).toEqual(['info (public)', 'encrypt', 'decrypt', 'encrypt', 'encrypt']);
  });

  it('the control without the meeting step finds no key pair and loses', async () => {
    const fixture = fixtureFile.cases[0]!;
    const game = createFeistelRecoveryChallenge(platform(fixture));
    const answer = await recover(game, false);
    const result = await game.finish(game.parseResult([...answer]));
    expect(result.won).toBe(false);
  });

  it('info() discloses only the slice size, the budget and the two known pairs', async () => {
    const fixture = fixtureFile.cases[1]!;
    const game = createFeistelRecoveryChallenge(platform(fixture));
    const info = (await game.oracles.info(undefined)) as Info & Record<string, unknown>;
    expect(Object.keys(info).sort()).toEqual(['key_bits', 'key_count', 'pairs', 'query_budget']);
    expect(info.key_bits).toBe(8);
    expect(info.key_count).toBe(256);
    expect(info.query_budget).toBe(520);
    expect(info.pairs.map(({ plaintext, ciphertext }) => [toHex(plaintext), toHex(ciphertext)])).toEqual(
      fixture.pairs.map(({ plaintext, ciphertext }) => [plaintext, ciphertext]),
    );
    expect(JSON.stringify(info, (_key, value: unknown) => (value instanceof Uint8Array ? toHex(value) : value))).not.toContain(
      fixture.base,
    );
  });

  it('requires both independent pair checks and rejects wrong keys', async () => {
    expect(bothPairsMatch(true, true)).toBe(true);
    expect(bothPairsMatch(false, true)).toBe(false);
    expect(bothPairsMatch(true, false)).toBe(false);
    const fixture = fixtureFile.cases[0]!;
    const game = createFeistelRecoveryChallenge(platform(fixture));
    const result = await game.finish(game.parseResult([fixture.k2_index, fixture.k1_index]));
    expect(result.won).toBe(false);
    expect(result.record).toMatchObject({ pair_one_match: false, pair_two_match: false });
  });

  it('explains each result in plain words', async () => {
    expect(explainResult(false, false, 3)).toBe(FIRST_PAIR_FAILS);
    expect(explainResult(false, true, 3)).toBe(FIRST_PAIR_FAILS);
    expect(explainResult(true, false, 3)).toBe(SECOND_PAIR_FAILS);
    expect(explainResult(true, true, 514)).toBe(winDetail(514));
    expect(winDetail(514)).toBe(
      'Your two key numbers turn both known plaintexts into their ciphertexts. Your program used 514 of 520 queries.',
    );
    const fixture = fixtureFile.cases[0]!;
    const game = createFeistelRecoveryChallenge(platform(fixture));
    const result = await game.finish(game.parseResult([1, 2]));
    expect(result).toMatchObject({ won: false, title: LOSS_TITLE, detail: FIRST_PAIR_FAILS });
    expect(result.record).toEqual({
      returned_key_numbers: [1, 2],
      pair_one_match: false,
      pair_two_match: false,
      key_bits_per_side: 8,
      queries_used: 0,
      query_budget: 520,
    });
  });

  it.each(decisions.answers)('decides the answer $wire as the Python kit does', ({ wire, accept, message }) => {
    const raw = fromWire(wire);
    if (accept) expect(readAnswer(raw)).toEqual(raw);
    else expect(() => readAnswer(raw)).toThrow(message!);
  });

  it.each(decisions.calls)('decides oracle.$method($wire) as the Python kit does', async ({ method, wire, accept, message }) => {
    const raw = fromWire(wire);
    const game = createFeistelRecoveryChallenge(platform(fixtureFile.cases[0]!));
    if (accept) {
      const { keys, block } = readCall(raw, method);
      const run = method === 'encrypt' ? encryptBlock : decryptBlock;
      const base = hex(fixtureFile.cases[0]!.base);
      const want = typeof keys === 'number'
        ? toHex(run(keyFromIndex(keys, 8, base), block))
        : keys.map((key) => toHex(run(keyFromIndex(key, 8, base), block)));
      const got = await game.oracles[method]!(raw);
      expect(Array.isArray(got) ? (got as Uint8Array[]).map(toHex) : toHex(got as Uint8Array)).toEqual(want);
    } else {
      await expect(game.oracles[method]!(raw)).rejects.toThrow(message!);
    }
  });

  it('fails closed on wrong result and oracle schemas', async () => {
    const fixture = fixtureFile.cases[0]!;
    const game = createFeistelRecoveryChallenge(platform(fixture));
    expect(() => game.parseResult(new Uint8Array(16))).toThrow(ANSWER_RULE);
    expect(() => game.parseResult([fixture.k1_index, 256])).toThrow(ANSWER_RULE);
    expect(() => game.parseResult([fixture.k1_index])).toThrow(ANSWER_RULE);
    expect(game.parseResult([fixture.k1_index, fixture.k2_index])).toEqual([fixture.k1_index, fixture.k2_index]);
    // The old interface, an 8-byte key, is refused: the keys are secret.
    await expect(game.oracles.encrypt([hex(fixture.k1), new Uint8Array(8)])).rejects.toThrow(keyNumberRule('encrypt'));
    const second = createFeistelRecoveryChallenge(platform(fixture));
    await expect(second.oracles.decrypt([256, new Uint8Array(8)])).rejects.toThrow(keyNumberRule('decrypt'));
    const third = createFeistelRecoveryChallenge(platform(fixture));
    await expect(third.oracles.encrypt([5, new Uint8Array(7)])).rejects.toThrow(/exactly 8 bytes/);
    // The first broken rule ends the game.
    await expect(third.oracles.info(undefined)).rejects.toThrow(/game has ended/);
  });

  it('enforces the query and public-call budgets', async () => {
    const fixture = fixtureFile.cases[0]!;
    const block = hex(fixture.pairs[0]!.plaintext);
    const single = createFeistelRecoveryChallenge(platform(fixture));
    for (let call = 0; call < CHALLENGE_QUERY_BUDGET; call += 1) await single.oracles.encrypt([call % 256, block]);
    await expect(single.oracles.decrypt([0, block])).rejects.toThrow(/Over budget.*520/s);

    const batched = createFeistelRecoveryChallenge(platform(fixture));
    await batched.oracles.encrypt([ALL_KEYS, block]);
    await batched.oracles.decrypt([ALL_KEYS, block]);
    await batched.oracles.encrypt([ALL_KEYS.slice(0, 8), block]);
    await expect(batched.oracles.encrypt([[0], block])).rejects.toThrow(/Over budget.*520.*521/s);

    // Every key number in a list counts, and the cost is charged before the call is checked.
    expect(queryCost([ALL_KEYS, block])).toBe(256);
    expect(queryCost([[], block])).toBe(1);
    expect(queryCost([5, block])).toBe(1);
    expect(queryCost('nonsense')).toBe(1);
    const malformed = createFeistelRecoveryChallenge(platform(fixture));
    await expect(malformed.oracles.encrypt([[...ALL_KEYS, ...ALL_KEYS, 0, 0, 0, 0, 0, 0, 0, 0, 0], new Uint8Array(3)])).rejects.toThrow(/Over budget/);

    const publicGame = createFeistelRecoveryChallenge(platform(fixture));
    await publicGame.oracles.info(undefined);
    await publicGame.oracles.info(undefined);
    await expect(publicGame.oracles.info(undefined)).rejects.toThrow(/at most 2/);
  });

  it('refuses malformed platform samples before exposing an oracle', () => {
    const fixture = fixtureFile.cases[0]!;
    const valid = platform(fixture).sample();
    expect(() => createFeistelRecoveryChallenge({ sample: () => ({ ...valid, base: new Uint8Array(7) }) })).toThrow(/key base/);
    expect(() => createFeistelRecoveryChallenge({ sample: () => ({ ...valid, k2Index: valid.k1Index }) })).toThrow(/key indices/);
    expect(() => createFeistelRecoveryChallenge({ sample: () => ({ ...valid, plaintexts: [valid.plaintexts[0], valid.plaintexts[0]] }) })).toThrow(/plaintext/);
  });

  it('draws fresh secret key bits, key numbers and plaintexts with crypto randomness', () => {
    const spy = vi.spyOn(globalThis.crypto, 'getRandomValues');
    const samples = Array.from({ length: 8 }, () => freshSample());
    expect(spy).toHaveBeenCalled();
    expect(new Set(samples.map(({ base }) => toHex(base))).size).toBe(8);
    expect(new Set(samples.map(({ plaintexts }) => toHex(plaintexts[0]))).size).toBe(8);
    expect(new Set(samples.map(({ k1Index }) => k1Index)).size).toBeGreaterThan(1);
    expect(new Set(samples.map(({ k2Index }) => k2Index)).size).toBeGreaterThan(1);
    for (const sample of samples) {
      expect(sample.k1Index).not.toBe(sample.k2Index);
      expect(toHex(sample.plaintexts[0])).not.toBe(toHex(sample.plaintexts[1]));
    }
  });

  it('games with the default platform differ, and their keys are not in the public 0101… slice', async () => {
    const one = createFeistelRecoveryChallenge();
    const two = createFeistelRecoveryChallenge();
    const first = (await one.oracles.info(undefined)) as Info;
    const second = (await two.oracles.info(undefined)) as Info;
    expect(toHex(first.pairs[0]!.ciphertext)).not.toBe(toHex(second.pairs[0]!.ciphertext));

    // A program that runs its own DES over the public base of the lab's exhibit
    // finds no key pair: the 48 fixed key bits of a game are secret.
    const publicBase = hex('0101010101010101');
    const table = new Set<string>();
    for (const index of ALL_KEYS) table.add(toHex(encryptBlock(keyFromIndex(index, 8, publicBase), first.pairs[0]!.plaintext)));
    const meets = ALL_KEYS.filter((index) => table.has(toHex(decryptBlock(keyFromIndex(index, 8, publicBase), first.pairs[0]!.ciphertext))));
    expect(meets).toEqual([]);
    // The same search through the oracle succeeds.
    const answer = await recover(one);
    expect((await one.finish(one.parseResult([...answer]))).won).toBe(true);
  });
});
