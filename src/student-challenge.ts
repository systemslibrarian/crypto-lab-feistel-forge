import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import starter from '../python/starters/recover.py?raw';
import solution from '../python/solutions/meet_in_the_middle.py?raw';
import {
  CHALLENGE_KEY_BITS,
  CHALLENGE_KEY_COUNT,
  CHALLENGE_OPERATION_BUDGET,
  createFeistelRecoveryChallenge,
} from './challenge/feistel-recovery';

export const PYTHON_STARTER = starter;
export const PYTHON_MEET_IN_THE_MIDDLE = solution;

const exercise: StudentExercise<Uint8Array> = {
  id: 'feistel-forge-double-des-recovery',
  label: 'Recover both double-DES keys',
  description:
    'Build a forward table for the first key, meet it with backward decryptions under the second key, and use the second pair to confirm the survivor.',
  inputHint:
    'Return exactly 16 bytes: the first eight-byte DES key followed immediately by the second eight-byte DES key.',
  apiHint:
    'def recover(oracle) reads info(); encrypt((key, block)) and decrypt((key, block)) accept and return eight-byte values.',
  metric: {
    kind: 'recovery',
    explanation:
      `Recovery success is the fraction of fresh reduced-space 2DES trials for which K1||K2 reproduces both known pairs. The reference search is exact across two ${CHALLENGE_KEY_BITS}-bit key slices; blind guessing has probability one in ${CHALLENGE_KEY_COUNT * CHALLENGE_KEY_COUNT}.`,
  },
  card: {
    construction:
      `Real 16-round DES under two fresh keys drawn from a public ${CHALLENGE_KEY_BITS}-bit slice per side, with two fresh known plaintext/ciphertext pairs.`,
    game:
      'Meet forward encryptions under K1 with backward decryptions under K2, then return the ordered key pair that survives the second known pair.',
    budget:
      `${CHALLENGE_OPERATION_BUDGET} counted DES encryptions or decryptions, enough for both complete key slices and the second-pair check.`,
    predict:
      'The meet-in-the-middle program should recover every generated pair. A blind 16-byte answer should not reproduce even the first pair.',
    // The card's reading note and link, as the shared withReadingNotes helper wrote them
    // before the Further reading list moved to src/reading.json (the same paper is listed
    // there for the Challenge).
    notes: [
      'Read: W. Diffie and M.E. Hellman, “Special Feature Exhaustive Cryptanalysis of the NBS Data Encryption Standard,” Computer, vol. 10, no. 6, 1977, pp. 74–84. The reduced-keyspace exercise implements the paper’s forward table and backward lookup, then checks a second known pair.',
    ],
    links: [{ href: 'https://doi.org/10.1109/c-m.1977.217750', label: 'Diffie and Hellman (1977), via its DOI' }],
  },
  starter: 'async function attack(_oracle) { return new Uint8Array(16); }',
  python: {
    starter,
    apiHint:
      'def recover(oracle) -> bytes returns exactly K1||K2: two ordered eight-byte DES keys, including their parity bits.',
  },
  worked: {
    source: 'async function attack(_oracle) { return new Uint8Array(16); }',
    pythonSource: solution,
    title: 'Meet the two searches in the middle',
    prediction: 'Exact two-key recovery within the complete reduced search space.',
    explanation:
      'The solution stores every forward middle value for K1, looks up every backward middle value for K2, and rejects a first-pair collision unless it also explains the second pair. It measures the classic attack on a browser-sized key slice; it does not make full-width DES key search cheap.',
  },
  createGame: () => createFeistelRecoveryChallenge(),
};

export function mountFeistelForgeChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [exercise],
    kind: 'Recover',
    level: 'Beginner',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Recover both keys of fresh toy double DES by meeting the two key searches in the middle.',
    intro:
      'Encrypting twice looks as though it should square the work of key search. It does not: the two halves can be searched separately and joined at their shared intermediate value. Your program performs that attack and the lab measures whether the returned ordered key pair explains two fresh observations.',
    rules:
      `Each trial samples two distinct keys and two distinct plaintext blocks, then proves that exactly one pair in the public reduced spaces explains both ciphertexts. Return the ordered keys as one 16-byte value, K1 followed by K2. The checker independently re-encrypts both known pairs; malformed calls, wrong return types, exceptions, exhausted budgets and timeouts fail closed.`,
    runtimeHint:
      'Every trial receives a fresh Python namespace, keys and plaintexts. Python runs in an isolated worker with an external deadline; a timeout terminates it and a later Run starts clean.',
    traceHint:
      'The transcript contains the public pairs and only the DES results requested by your program. It never prints the sampled key indices before scoring.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Generate every candidate key in the public first-key slice.',
        'Store the forward middle value for the first known plaintext.',
        'Decrypt the first ciphertext under every second-key candidate.',
        'Use the second known pair before returning K1 followed by K2.',
      ],
      handIn:
        'Submit your Python program, completed run identifier, successes and operation counts, plus one sentence explaining why the full attack scales like two key searches rather than their product.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: {
      href: 'feistel-forge-python-kit.zip',
      label: 'Download the Python kit',
    },
    exportFilename: 'feistel-forge-key-recovery.json',
  });
}
