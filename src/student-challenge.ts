import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import starter from '../python/starters/recover.py?raw';
import solution from '../python/solutions/meet_in_the_middle.py?raw';
import {
  CHALLENGE_KEY_COUNT,
  CHALLENGE_PUBLIC_LIMIT,
  CHALLENGE_QUERY_BUDGET,
  createFeistelRecoveryChallenge,
} from './challenge/feistel-recovery';

export const PYTHON_STARTER = starter;
export const PYTHON_MEET_IN_THE_MIDDLE = solution;

const API_HINT =
  `def recover(oracle) -> tuple[int, int]. oracle.info() gives the two known pairs. oracle.encrypt(k, block) and oracle.decrypt(k, block) run DES on 8 bytes under key number k, from 0 to ${CHALLENGE_KEY_COUNT - 1}. Give a list of key numbers instead of k to get a list of blocks. Each key number costs 1 query.`;

/** The shared quick reference says that recover returns bytes. Here it returns two key numbers. */
export const QUICK_REFERENCE =
  'In this lab, <code>recover(oracle)</code> returns two key numbers, for example <code>return (17, 203)</code>: the number of the first key, then the number of the second key. <code>oracle.encrypt(5, block)</code> returns 8 bytes; <code>oracle.encrypt([0, 1, 2], block)</code> returns a list of 3 blocks, one for each key number.';

const exercise: StudentExercise<readonly [number, number]> = {
  id: 'feistel-forge-double-des-recovery',
  label: 'Recover both double-DES keys',
  description:
    `Two known plaintexts were each encrypted twice with DES: first under a secret key K1, then under a secret key K2. Find the key numbers of K1 and K2 with at most ${CHALLENGE_QUERY_BUDGET} queries.`,
  inputHint:
    `Return two whole numbers, (k1, k2): the key number of K1 and then the key number of K2. Each is from 0 to ${CHALLENGE_KEY_COUNT - 1}.`,
  apiHint: API_HINT,
  metric: {
    kind: 'recovery',
    explanation:
      `Success rate: the share of fresh games in which your two key numbers turn both known plaintexts into their ciphertexts. A random guess wins about 1 game in 65,000, because there are ${CHALLENGE_KEY_COUNT} × ${CHALLENGE_KEY_COUNT - 1} possible pairs of different keys.`,
  },
  card: {
    construction:
      `Double DES with this lab's real 16-round DES: C = E(K2, E(K1, P)). The candidate keys differ only in 8 key bits, so there are ${CHALLENGE_KEY_COUNT} candidate keys for K1 and the same ${CHALLENGE_KEY_COUNT} for K2, numbered 0 to ${CHALLENGE_KEY_COUNT - 1}. The other 48 key bits are new and secret in every game, so only the oracle can run DES under a candidate key.`,
    game:
      'You get two known pairs, each a plaintext P and its ciphertext C. Return the key numbers (k1, k2). You win if K1 and K2 turn both known plaintexts into their ciphertexts. Testing every pair of keys one by one would need more than 65,000 queries.',
    budget:
      `${CHALLENGE_QUERY_BUDGET} queries per game. One query is one DES operation: each key number that you send to encrypt or decrypt costs 1 query, so a call with a list of 256 key numbers costs 256. info() is free, at most ${CHALLENGE_PUBLIC_LIMIT} times.`,
    predict:
      'How many queries does an attack need if it searches K1 and K2 separately and then matches the two searches? Will it win every game?',
    // The card's reading note and link, as the shared withReadingNotes helper wrote them
    // before the Further reading list moved to src/reading.json (the same paper is listed
    // there for the Challenge).
    notes: [
      'Read: W. Diffie and M.E. Hellman, “Special Feature Exhaustive Cryptanalysis of the NBS Data Encryption Standard,” Computer, vol. 10, no. 6, 1977, pp. 74–84. The meet-in-the-middle attack on double encryption is credited to this article.',
    ],
    links: [{ href: 'https://doi.org/10.1109/c-m.1977.217750', label: 'Diffie and Hellman (1977), via its DOI' }],
  },
  starter: 'async function attack(_oracle) { return [0, 1]; }',
  python: {
    starter,
    apiHint: API_HINT,
  },
  worked: {
    source: 'async function attack(_oracle) { return [0, 1]; }',
    pythonSource: solution,
    title: 'Meet in the middle',
    prediction:
      'It wins every game with 514 queries: 256 forward, 256 backward and 2 to check the second pair.',
    explanation:
      'With the right keys, E(K1, P) and D(K2, C) are the same 8 bytes, the middle value. So the solution encrypts P under all 256 first keys and keeps the results in a table. Then it decrypts C under all 256 second keys and looks each result up in the table. That costs 256 + 256 queries, while testing all 65,536 key pairs one by one costs far more: the two searches are added, not multiplied. With real 56-bit keys the same attack needs about 2^57 DES operations, not 2^112, so double DES is only about one bit stronger than single DES. A wrong pair can meet in the middle by chance, so the solution checks every candidate on the second pair. In this small game that almost never happens, but with real 56-bit keys about 2^48 wrong pairs match one known pair. This is why DES was replaced by triple DES, not double DES: with three keys, meeting in the middle still leaves about 2^112 DES operations.',
  },
  createGame: () => createFeistelRecoveryChallenge(),
};

export function mountFeistelForgeChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [exercise],
    kind: 'Recover',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: `Find both keys of double DES with a meet-in-the-middle attack, using at most ${CHALLENGE_QUERY_BUDGET} queries.`,
    intro:
      'Double DES encrypts twice, with two keys. It looks as if an attacker must try every pair of keys. But the right pair meets in the middle: encrypting the plaintext under K1 gives the same 8 bytes as decrypting the ciphertext under K2. So the two keys can be searched one at a time. Your program does this with 256 candidate keys on each side.',
    rules:
      `Every game draws two different secret keys and two different known plaintexts, and the page checks that exactly one pair of candidate keys explains both known pairs. Return (k1, k2). You win if these two keys turn both known plaintexts into their ciphertexts. If your program breaks a rule (a wrong call, a wrong return type, more than ${CHALLENGE_QUERY_BUDGET} queries, an error or more than 4 seconds), the game ends as an error, never as a win.`,
    runtimeHint:
      'Every game starts your program again, with new keys and plaintexts. Python runs in a closed part of the page with no access to the game. If a game takes more than 4 seconds, Python is stopped, and the next Run starts it again.',
    traceHint:
      'This list shows every oracle call of the last game: info() with the two known pairs, then each encrypt and decrypt call with its key numbers and results. Long lists are shortened. It never shows the secret keys.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Predict: how many queries does a search of every key pair need? How many does a meet-in-the-middle attack need?',
        'Run the starter once and read what info() gives you.',
        'Write the forward step: encrypt the first known plaintext under all 256 key numbers and keep the results in a dictionary.',
        'Write the backward step and the check on the second pair, then run 20 games.',
        'Compare the queries that your program used with your prediction.',
      ],
      handIn:
        'Hand in your program, the file that Export experiment JSON saves, and one sentence: why does breaking double DES with two 56-bit keys take about 2^57 DES operations, not 2^112?',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: {
      href: 'feistel-forge-python-kit.zip',
      label: 'Download the Python kit',
    },
    exportFilename: 'feistel-forge-key-recovery.json',
    onMount: (mounted) => {
      // The starter prints what arrived. The printed-text box and its section share one name, which
      // axe reports as two landmarks with the same name; the box gets a name of its own.
      const printed = mounted.querySelector('#student-output');
      printed?.removeAttribute('aria-labelledby');
      printed?.setAttribute('aria-label', 'Printed text of the last game');
      for (const item of mounted.querySelectorAll('#student-python-reference li')) {
        const text = item.textContent ?? '';
        if (text.includes('recover returns bytes')) item.innerHTML = QUICK_REFERENCE;
        else if (text.includes('byte format on the card')) item.remove();
      }
    },
  });
}
