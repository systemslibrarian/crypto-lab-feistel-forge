import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import { keyFromIndex } from '../attacks/complement';
import { doubleDesEncrypt } from '../attacks/mitm';
import { bytesEqual, toHex } from '../des/bytes';
import { decryptBlock, encryptBlock } from '../des/des';
import {
  bothPairsMatch,
  CHALLENGE_KEY_BITS,
  CHALLENGE_KEY_COUNT,
  CHALLENGE_OPERATION_BUDGET,
  CHALLENGE_PUBLIC_LIMIT,
  createFeistelRecoveryChallenge,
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

function hex(value: string): Uint8Array {
  return Uint8Array.from(value.match(/../g)!.map((byte) => Number.parseInt(byte, 16)));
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

function concatenate(left: Uint8Array, right: Uint8Array): Uint8Array {
  const output = new Uint8Array(left.length + right.length);
  output.set(left);
  output.set(right, left.length);
  return output;
}

async function recover(game: ReturnType<typeof createFeistelRecoveryChallenge>): Promise<Uint8Array> {
  const info = await game.oracles.info(undefined) as {
    key_bits: number;
    key_count: number;
    key_base: Uint8Array;
    pairs: readonly { plaintext: Uint8Array; ciphertext: Uint8Array }[];
  };
  const table = new Map<string, Uint8Array[]>();
  for (let index = 0; index < info.key_count; index += 1) {
    const key = keyFromIndex(index, info.key_bits, info.key_base);
    const middle = await game.oracles.encrypt([key, info.pairs[0]!.plaintext]) as Uint8Array;
    const bucket = table.get(toHex(middle));
    if (bucket) bucket.push(key);
    else table.set(toHex(middle), [key]);
  }
  for (let index = 0; index < info.key_count; index += 1) {
    const k2 = keyFromIndex(index, info.key_bits, info.key_base);
    const middle = await game.oracles.decrypt([k2, info.pairs[0]!.ciphertext]) as Uint8Array;
    for (const k1 of table.get(toHex(middle)) ?? []) {
      const first = await game.oracles.encrypt([k1, info.pairs[1]!.plaintext]) as Uint8Array;
      const second = await game.oracles.encrypt([k2, first]) as Uint8Array;
      if (bytesEqual(second, info.pairs[1]!.ciphertext)) return concatenate(k1, k2);
    }
  }
  return new Uint8Array(16);
}

describe('Feistel Forge 2DES key-recovery Challenge contract', () => {
  it('pins the reduced space, call budgets and published single-DES vector', () => {
    expect(CHALLENGE_KEY_BITS).toBe(8);
    expect(CHALLENGE_KEY_COUNT).toBe(256);
    expect(CHALLENGE_OPERATION_BUDGET).toBe(520);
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

  it.each(fixtureFile.cases)('accepts an independently searched $id K1||K2', async (fixture) => {
    const game = createFeistelRecoveryChallenge(platform(fixture));
    const result = await game.finish(game.parseResult(await recover(game)));
    expect(result.won).toBe(true);
    expect(result.record).toMatchObject({
      pair_one_match: true,
      pair_two_match: true,
      key_bits_per_side: 8,
      des_operations: 259 + fixture.k2_index,
    });
  });

  it('requires both independent pair checks and rejects wrong keys', async () => {
    expect(bothPairsMatch(true, true)).toBe(true);
    expect(bothPairsMatch(false, true)).toBe(false);
    expect(bothPairsMatch(true, false)).toBe(false);
    const fixture = fixtureFile.cases[0]!;
    const game = createFeistelRecoveryChallenge(platform(fixture));
    const wrong = concatenate(keyFromIndex(0, 8, hex(fixture.base)), keyFromIndex(1, 8, hex(fixture.base)));
    const result = await game.finish(game.parseResult(wrong));
    expect(result.won).toBe(false);
    expect(result.record).toMatchObject({ pair_one_match: false });
  });

  it('fails closed on wrong result and oracle schemas', async () => {
    const game = createFeistelRecoveryChallenge(platform(fixtureFile.cases[0]!));
    expect(() => game.parseResult('keys')).toThrow(/must return bytes/);
    expect(() => game.parseResult(new Uint8Array(15))).toThrow(/exactly 16 bytes/);
    await expect(game.oracles.encrypt([new Uint8Array(7), new Uint8Array(8)])).rejects.toThrow(/exactly 8 bytes/);
    const second = createFeistelRecoveryChallenge(platform(fixtureFile.cases[0]!));
    await expect(second.oracles.decrypt([new Uint8Array(8)])).rejects.toThrow(/expects \(key, block\)/);
    const third = createFeistelRecoveryChallenge(platform(fixtureFile.cases[0]!));
    await expect(third.oracles.encrypt([new Uint8Array(8), new Uint8Array(7)])).rejects.toThrow(/exactly 8 bytes/);
  });

  it('enforces DES-operation and public-call budgets', async () => {
    const fixture = fixtureFile.cases[0]!;
    const game = createFeistelRecoveryChallenge(platform(fixture));
    const argument = [hex(fixture.k1), hex(fixture.pairs[0]!.plaintext)];
    for (let call = 0; call < CHALLENGE_OPERATION_BUDGET; call += 1) await game.oracles.encrypt(argument);
    await expect(game.oracles.encrypt(argument)).rejects.toThrow(/Over budget.*520/s);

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
});
