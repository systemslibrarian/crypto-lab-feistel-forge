import {
  createBudgetedGame,
  type KitLogEntry,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { keyFromIndex } from '../attacks/complement';
import { doubleDesEncrypt } from '../attacks/mitm';
import { bytesEqual, toHex } from '../des/bytes';
import { decryptBlock, encryptBlock } from '../des/des';

export const CHALLENGE_KEY_BITS = 8;
export const CHALLENGE_KEY_COUNT = 2 ** CHALLENGE_KEY_BITS;
/** Each key number sent to encrypt or decrypt is one query: one DES operation. */
export const CHALLENGE_QUERY_BUDGET = 520;
export const CHALLENGE_PUBLIC_LIMIT = 2;

/**
 * One game. `base` holds the 48 key bits that are the same for every candidate
 * key. They are SECRET in this game: with them public, a program could run its
 * own DES and try all 65,536 key pairs without a single query, so the query
 * budget would measure nothing. Hidden, they leave the oracle as the only way
 * to run DES under a candidate key, and every such run is counted.
 */
export interface FeistelRecoverySample {
  readonly base: Uint8Array;
  readonly k1Index: number;
  readonly k2Index: number;
  readonly plaintexts: readonly [Uint8Array, Uint8Array];
}

export interface FeistelRecoveryPlatform {
  sample(): FeistelRecoverySample;
}

function freshBytes(length: number): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(length));
}

/** A fresh game: secret key bits, two different key numbers and two different plaintexts. */
export function freshSample(): FeistelRecoverySample {
  for (let attempt = 0; attempt < 256; attempt += 1) {
    const indices = freshBytes(2);
    const first = freshBytes(8);
    const second = freshBytes(8);
    if (indices[0] === indices[1] || bytesEqual(first, second)) continue;
    return {
      base: freshBytes(8),
      k1Index: indices[0]!,
      k2Index: indices[1]!,
      plaintexts: [first, second],
    };
  }
  throw new Error('Random source did not produce distinct keys and plaintexts.');
}

const webPlatform: FeistelRecoveryPlatform = { sample: freshSample };

function validIndex(value: number): boolean {
  return Number.isInteger(value) && value >= 0 && value < CHALLENGE_KEY_COUNT;
}

function validateSample(sample: FeistelRecoverySample): void {
  if (!(sample.base instanceof Uint8Array) || sample.base.length !== 8) {
    throw new Error('Feistel Challenge platform returned an invalid eight-byte key base.');
  }
  if (!validIndex(sample.k1Index) || !validIndex(sample.k2Index) || sample.k1Index === sample.k2Index) {
    throw new Error('Feistel Challenge platform returned invalid or equal key indices.');
  }
  if (
    sample.plaintexts.length !== 2 ||
    sample.plaintexts.some((value) => !(value instanceof Uint8Array) || value.length !== 8) ||
    bytesEqual(sample.plaintexts[0], sample.plaintexts[1])
  ) {
    throw new Error('Feistel Challenge platform returned invalid or repeated plaintext blocks.');
  }
}

// ─── what a student's program may send ───────────────────────────────────────
// The Python kit (python/oracle.py) makes the same checks in the same order with
// the same words; python/fixtures/decisions.json holds the cases both test.

/** A whole number as the page receives it from Python: 3 and 3.0 are the same; True is not a number. */
function isKeyNumber(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0 && value < CHALLENGE_KEY_COUNT;
}

export function callShape(name: string): string {
  return `oracle.${name} takes a key number (or a list of key numbers) and an 8-byte block, for example oracle.${name}(5, block).`;
}

export function keyNumberRule(name: string): string {
  return `oracle.${name}: a key number is a whole number from 0 to ${CHALLENGE_KEY_COUNT - 1}. The 8-byte keys are secret in this game, so you send key numbers, not key bytes.`;
}

export const EMPTY_KEY_LIST = (name: string): string => `oracle.${name}: the list of key numbers is empty.`;
export const BLOCK_RULE = (name: string): string => `oracle.${name}: the block must be exactly 8 bytes.`;
export const ANSWER_RULE =
  `recover(oracle) must return two key numbers (k1, k2), each a whole number from 0 to ${CHALLENGE_KEY_COUNT - 1}, for example return (17, 203).`;

/** How many queries one call costs: one for each key number. It runs before the call is checked. */
export function queryCost(raw: unknown): number {
  if (Array.isArray(raw) && raw.length === 2 && Array.isArray(raw[0])) return Math.max(1, raw[0].length);
  return 1;
}

function readBlock(value: unknown, name: string): Uint8Array {
  if (value instanceof Uint8Array) {
    if (value.length !== 8) throw new TypeError(BLOCK_RULE(name));
    return value.slice();
  }
  if (Array.isArray(value) && value.length === 8 && value.every((item) => typeof item === 'number' && Number.isInteger(item) && item >= 0 && item <= 255)) {
    return Uint8Array.from(value as number[]);
  }
  throw new TypeError(BLOCK_RULE(name));
}

export function readCall(raw: unknown, name: string): { readonly keys: number | readonly number[]; readonly block: Uint8Array } {
  if (!Array.isArray(raw) || raw.length !== 2) throw new TypeError(callShape(name));
  const [keys, block] = raw as [unknown, unknown];
  let numbers: number | readonly number[];
  if (Array.isArray(keys)) {
    if (keys.length === 0) throw new TypeError(EMPTY_KEY_LIST(name));
    if (!keys.every(isKeyNumber)) throw new TypeError(keyNumberRule(name));
    numbers = keys.slice() as number[];
  } else {
    if (!isKeyNumber(keys)) throw new TypeError(keyNumberRule(name));
    numbers = keys;
  }
  return { keys: numbers, block: readBlock(block, name) };
}

export function readAnswer(raw: unknown): readonly [number, number] {
  if (!Array.isArray(raw) || raw.length !== 2 || !isKeyNumber(raw[0]) || !isKeyNumber(raw[1])) {
    throw new TypeError(ANSWER_RULE);
  }
  return [raw[0], raw[1]];
}

// ─── judging ─────────────────────────────────────────────────────────────────

function countedQueries(log: readonly KitLogEntry[]): number {
  return log.filter(({ counted }) => counted).reduce((total, { input }) => total + queryCost(input), 0);
}

export function bothPairsMatch(firstMatch: boolean, secondMatch: boolean): boolean {
  return firstMatch && secondMatch;
}

export const WIN_TITLE = 'Both keys recovered';
export const LOSS_TITLE = 'Wrong key numbers';
export const FIRST_PAIR_FAILS =
  'These two key numbers do not turn the first known plaintext into the first known ciphertext.';
export const SECOND_PAIR_FAILS =
  'These two key numbers match the first known pair but not the second. Check every candidate on the second pair before you return it.';
export const winDetail = (queries: number): string =>
  `Your two key numbers turn both known plaintexts into their ciphertexts. Your program used ${queries} of ${CHALLENGE_QUERY_BUDGET} queries.`;

/** The first failed condition in plain words, or the win text. */
export function explainResult(firstMatch: boolean, secondMatch: boolean, queries: number): string {
  if (!firstMatch) return FIRST_PAIR_FAILS;
  if (!secondMatch) return SECOND_PAIR_FAILS;
  return winDetail(queries);
}

function survivorCount(sample: FeistelRecoverySample, ciphertexts: readonly [Uint8Array, Uint8Array]): number {
  const table = new Map<string, number[]>();
  for (let index = 0; index < CHALLENGE_KEY_COUNT; index += 1) {
    const middle = toHex(encryptBlock(keyFromIndex(index, CHALLENGE_KEY_BITS, sample.base), sample.plaintexts[0]));
    const bucket = table.get(middle);
    if (bucket) bucket.push(index);
    else table.set(middle, [index]);
  }

  let survivors = 0;
  let sampledPairSurvives = false;
  for (let second = 0; second < CHALLENGE_KEY_COUNT; second += 1) {
    const k2 = keyFromIndex(second, CHALLENGE_KEY_BITS, sample.base);
    const middle = toHex(decryptBlock(k2, ciphertexts[0]));
    for (const first of table.get(middle) ?? []) {
      const k1 = keyFromIndex(first, CHALLENGE_KEY_BITS, sample.base);
      if (!bytesEqual(doubleDesEncrypt(k1, k2, sample.plaintexts[1]), ciphertexts[1])) continue;
      survivors += 1;
      sampledPairSurvives ||= first === sample.k1Index && second === sample.k2Index;
    }
  }
  return sampledPairSurvives ? survivors : -survivors;
}

/** A reduced-keyspace 2DES recovery game using this lab's own DES and key slices.
 * The checker accepts only key numbers whose keys re-encrypt both known pairs. */
export function createFeistelRecoveryChallenge(
  platform: FeistelRecoveryPlatform = webPlatform,
): StudentGame<readonly [number, number]> {
  const sample = platform.sample();
  validateSample(sample);
  const keyFor = (index: number): Uint8Array => keyFromIndex(index, CHALLENGE_KEY_BITS, sample.base);
  const k1 = keyFor(sample.k1Index);
  const k2 = keyFor(sample.k2Index);
  const ciphertexts: readonly [Uint8Array, Uint8Array] = [
    doubleDesEncrypt(k1, k2, sample.plaintexts[0]),
    doubleDesEncrypt(k1, k2, sample.plaintexts[1]),
  ];
  if (survivorCount(sample, ciphertexts) !== 1) {
    throw new Error('Feistel Challenge platform did not produce one unique two-pair survivor.');
  }

  const desOracle = (name: string, run: (key: Uint8Array, block: Uint8Array) => Uint8Array) => ({
    counted: true,
    cost: queryCost,
    run(raw: unknown): WireValue {
      const { keys, block } = readCall(raw, name);
      if (typeof keys === 'number') return run(keyFor(keys), block);
      return keys.map((index) => run(keyFor(index), block));
    },
  });

  return createBudgetedGame({
    budget: CHALLENGE_QUERY_BUDGET,
    publicLimit: CHALLENGE_PUBLIC_LIMIT,
    methods: {
      info: {
        counted: false,
        run: (): WireValue => ({
          key_bits: CHALLENGE_KEY_BITS,
          key_count: CHALLENGE_KEY_COUNT,
          query_budget: CHALLENGE_QUERY_BUDGET,
          pairs: sample.plaintexts.map((plaintext, index) => ({
            plaintext: plaintext.slice(),
            ciphertext: ciphertexts[index]!.slice(),
          })),
        }),
      },
      encrypt: desOracle('encrypt', encryptBlock),
      decrypt: desOracle('decrypt', decryptBlock),
    },
    parseResult: readAnswer,
    judge([first, second], log) {
      const candidateK1 = keyFor(first);
      const candidateK2 = keyFor(second);
      const firstMatch = bytesEqual(
        doubleDesEncrypt(candidateK1, candidateK2, sample.plaintexts[0]),
        ciphertexts[0],
      );
      const secondMatch = bytesEqual(
        doubleDesEncrypt(candidateK1, candidateK2, sample.plaintexts[1]),
        ciphertexts[1],
      );
      const won = bothPairsMatch(firstMatch, secondMatch);
      const queries = countedQueries(log);
      return {
        won,
        title: won ? WIN_TITLE : LOSS_TITLE,
        detail: explainResult(firstMatch, secondMatch, queries),
        record: {
          returned_key_numbers: [first, second],
          pair_one_match: firstMatch,
          pair_two_match: secondMatch,
          key_bits_per_side: CHALLENGE_KEY_BITS,
          queries_used: queries,
          query_budget: CHALLENGE_QUERY_BUDGET,
        },
      };
    },
  });
}
