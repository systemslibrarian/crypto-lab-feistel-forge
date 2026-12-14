import {
  createBudgetedGame,
  readBytes,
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
export const CHALLENGE_OPERATION_BUDGET = 520;
export const CHALLENGE_PUBLIC_LIMIT = 2;

const PUBLIC_BASE = Uint8Array.of(1, 1, 1, 1, 1, 1, 1, 1);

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

const webPlatform: FeistelRecoveryPlatform = {
  sample() {
    for (let attempt = 0; attempt < 256; attempt += 1) {
      const indices = freshBytes(2);
      const first = freshBytes(8);
      const second = freshBytes(8);
      if (indices[0] === indices[1] || bytesEqual(first, second)) continue;
      return {
        base: PUBLIC_BASE.slice(),
        k1Index: indices[0]!,
        k2Index: indices[1]!,
        plaintexts: [first, second],
      };
    }
    throw new Error('Random source did not produce distinct keys and plaintexts.');
  },
};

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

function candidateKeys(raw: unknown, where: string): readonly [Uint8Array, Uint8Array] {
  if (!Array.isArray(raw) || raw.length !== 2) {
    throw new TypeError(`${where} expects (key, block).`);
  }
  return [
    readBytes(raw[0], `${where} key`, { exact: 8 }),
    readBytes(raw[1], `${where} block`, { exact: 8 }),
  ];
}

function countedOperations(log: readonly KitLogEntry[]): number {
  return log.filter(({ counted }) => counted).length;
}

export function bothPairsMatch(firstMatch: boolean, secondMatch: boolean): boolean {
  return firstMatch && secondMatch;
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

/** A reduced-keyspace 2DES recovery game using this lab's authoritative DES.
 * The checker accepts only a returned K1||K2 that re-encrypts both public pairs. */
export function createFeistelRecoveryChallenge(
  platform: FeistelRecoveryPlatform = webPlatform,
): StudentGame<Uint8Array> {
  const sample = platform.sample();
  validateSample(sample);
  const k1 = keyFromIndex(sample.k1Index, CHALLENGE_KEY_BITS, sample.base);
  const k2 = keyFromIndex(sample.k2Index, CHALLENGE_KEY_BITS, sample.base);
  const ciphertexts: readonly [Uint8Array, Uint8Array] = [
    doubleDesEncrypt(k1, k2, sample.plaintexts[0]),
    doubleDesEncrypt(k1, k2, sample.plaintexts[1]),
  ];
  if (survivorCount(sample, ciphertexts) !== 1) {
    throw new Error('Feistel Challenge platform did not produce one unique two-pair survivor.');
  }

  return createBudgetedGame({
    budget: CHALLENGE_OPERATION_BUDGET,
    publicLimit: CHALLENGE_PUBLIC_LIMIT,
    methods: {
      info: {
        counted: false,
        run: (): WireValue => ({
          key_bits: CHALLENGE_KEY_BITS,
          key_count: CHALLENGE_KEY_COUNT,
          key_base: sample.base.slice(),
          operation_budget: CHALLENGE_OPERATION_BUDGET,
          pairs: sample.plaintexts.map((plaintext, index) => ({
            plaintext: plaintext.slice(),
            ciphertext: ciphertexts[index]!.slice(),
          })),
        }),
      },
      encrypt: {
        counted: true,
        run(raw) {
          const [key, block] = candidateKeys(raw, 'oracle.encrypt');
          return encryptBlock(key, block);
        },
      },
      decrypt: {
        counted: true,
        run(raw) {
          const [key, block] = candidateKeys(raw, 'oracle.decrypt');
          return decryptBlock(key, block);
        },
      },
    },
    parseResult(raw) {
      if (!(raw instanceof Uint8Array)) {
        throw new TypeError('recover(oracle) must return bytes containing K1||K2.');
      }
      return readBytes(raw, 'recover(oracle)', { exact: 16 });
    },
    judge(answer, log) {
      const candidateK1 = answer.slice(0, 8);
      const candidateK2 = answer.slice(8, 16);
      const firstMatch = bytesEqual(
        doubleDesEncrypt(candidateK1, candidateK2, sample.plaintexts[0]),
        ciphertexts[0],
      );
      const secondMatch = bytesEqual(
        doubleDesEncrypt(candidateK1, candidateK2, sample.plaintexts[1]),
        ciphertexts[1],
      );
      const won = bothPairsMatch(firstMatch, secondMatch);
      const operations = countedOperations(log);
      return {
        won,
        title: won ? 'Both 2DES keys recovered' : 'Candidate key pair rejected',
        detail: won
          ? `K1||K2 re-encrypts both known pairs. The attack used ${operations} of ${CHALLENGE_OPERATION_BUDGET} counted DES operations.`
          : !firstMatch
            ? 'The returned K1||K2 does not reproduce the first known plaintext/ciphertext pair.'
            : 'The returned K1||K2 matches the first pair but fails the independent second-pair sieve.',
        record: {
          pair_one_match: firstMatch,
          pair_two_match: secondMatch,
          key_bits_per_side: CHALLENGE_KEY_BITS,
          des_operations: operations,
          operation_budget: CHALLENGE_OPERATION_BUDGET,
        },
      };
    },
  });
}
