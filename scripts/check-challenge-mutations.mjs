/** Tier A Challenge mutations. Every mutant builds, changes the production
 * artifact, fails its named owner, and is restored in an isolated copy. */
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { cpSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const temporary = mkdtempSync(join(tmpdir(), 'feistel-forge-challenge-mutations-'));
const sourceFile = 'src/challenge/feistel-recovery.ts';
const testFile = 'src/challenge/feistel-recovery.test.ts';
const original = readFileSync(join(root, sourceFile), 'utf8');

const pairOwner = 'requires both independent pair checks and rejects wrong keys';
const schemaOwner = 'fails closed on wrong result and oracle schemas';
const decisionOwner = 'as the Python kit does';
const sampleOwner = 'refuses malformed platform samples before exposing an oracle';
const budgetOwner = 'enforces the query and public-call budgets';
const searchOwner = 'accepts an independently searched lower-slice key-number pair';
const infoOwner = 'info() discloses only the slice size, the budget and the two known pairs';
const freshOwner = 'draws fresh secret key bits, key numbers and plaintexts with crypto randomness';
const secretOwner = 'games with the default platform differ, and their keys are not in the public 0101… slice';
const explainOwner = 'explains each result in plain words';
const owners = {
  'first-pair condition omitted': pairOwner,
  'second-pair condition omitted': pairOwner,
  'three-number answer accepted': decisionOwner,
  'key number 256 accepted': schemaOwner,
  'seven-byte oracle block accepted': schemaOwner,
  'empty list of key numbers accepted': decisionOwner,
  'out-of-range number inside a key list accepted': decisionOwner,
  'equal sampled keys accepted': sampleOwner,
  'repeated sampled plaintext accepted': sampleOwner,
  '521st query accepted': budgetOwner,
  'third public info call accepted': budgetOwner,
  'a list of key numbers charged as one query': budgetOwner,
  'query cost ignores the length of the list': budgetOwner,
  'encrypt oracle decrypts instead': searchOwner,
  'decrypt oracle encrypts instead': searchOwner,
  'returned key numbers swapped by checker': searchOwner,
  'record counts calls instead of queries': searchOwner,
  'info discloses the secret key base': infoOwner,
  'public fixed key base': secretOwner,
  'fixed first plaintext': freshOwner,
  'fixed first key number': freshOwner,
  'second-pair failure explained as a first-pair failure': explainOwner,
};

const mutations = [
  ['first-pair condition omitted', 'return firstMatch && secondMatch;', 'return (firstMatch || true) && secondMatch;'],
  ['second-pair condition omitted', 'return firstMatch && secondMatch;', 'return firstMatch && (secondMatch || true);'],
  [
    'three-number answer accepted',
    'if (!Array.isArray(raw) || raw.length !== 2 || !isKeyNumber(raw[0]) || !isKeyNumber(raw[1])) {',
    'if (!Array.isArray(raw) || raw.length < 2 || !isKeyNumber(raw[0]) || !isKeyNumber(raw[1])) {',
  ],
  [
    'key number 256 accepted',
    "return typeof value === 'number' && Number.isInteger(value) && value >= 0 && value < CHALLENGE_KEY_COUNT;",
    "return typeof value === 'number' && Number.isInteger(value) && value >= 0 && value <= CHALLENGE_KEY_COUNT;",
  ],
  ['seven-byte oracle block accepted', 'if (value.length !== 8) throw new TypeError(BLOCK_RULE(name));', 'if (value.length < 7) throw new TypeError(BLOCK_RULE(name));'],
  ['empty list of key numbers accepted', '    if (keys.length === 0) throw new TypeError(EMPTY_KEY_LIST(name));\n', ''],
  ['out-of-range number inside a key list accepted', 'if (!keys.every(isKeyNumber)) throw', 'if (!isKeyNumber(keys[0])) throw'],
  [
    'equal sampled keys accepted',
    'if (!validIndex(sample.k1Index) || !validIndex(sample.k2Index) || sample.k1Index === sample.k2Index) {',
    'if (!validIndex(sample.k1Index) || !validIndex(sample.k2Index)) {',
  ],
  [
    'repeated sampled plaintext accepted',
    '    bytesEqual(sample.plaintexts[0], sample.plaintexts[1])\n  ) {',
    '    false\n  ) {',
  ],
  ['521st query accepted', 'export const CHALLENGE_QUERY_BUDGET = 520;', 'export const CHALLENGE_QUERY_BUDGET = 521;'],
  ['third public info call accepted', 'export const CHALLENGE_PUBLIC_LIMIT = 2;', 'export const CHALLENGE_PUBLIC_LIMIT = 3;'],
  ['a list of key numbers charged as one query', '    cost: queryCost,\n', ''],
  ['query cost ignores the length of the list', 'return Math.max(1, raw[0].length);', 'return 1;'],
  ['encrypt oracle decrypts instead', "encrypt: desOracle('encrypt', encryptBlock),", "encrypt: desOracle('encrypt', decryptBlock),"],
  ['decrypt oracle encrypts instead', "decrypt: desOracle('decrypt', decryptBlock),", "decrypt: desOracle('decrypt', encryptBlock),"],
  ['returned key numbers swapped by checker', 'const candidateK1 = keyFor(first);', 'const candidateK1 = keyFor(second);'],
  [
    'record counts calls instead of queries',
    'return log.filter(({ counted }) => counted).reduce((total, { input }) => total + queryCost(input), 0);',
    'return log.filter(({ counted }) => counted).length;',
  ],
  ['info discloses the secret key base', '          key_bits: CHALLENGE_KEY_BITS,\n', '          key_base: sample.base.slice(),\n          key_bits: CHALLENGE_KEY_BITS,\n'],
  ['public fixed key base', '      base: freshBytes(8),', '      base: Uint8Array.of(1, 1, 1, 1, 1, 1, 1, 1),'],
  ['fixed first plaintext', '    const first = freshBytes(8);', '    const first = new Uint8Array(8);'],
  ['fixed first key number', '      k1Index: indices[0]!,', '      k1Index: 7,'],
  ['second-pair failure explained as a first-pair failure', 'if (!secondMatch) return SECOND_PAIR_FAILS;', 'if (!secondMatch) return FIRST_PAIR_FAILS;'],
];

function run(command, args) {
  return spawnSync(command, args, {
    cwd: temporary,
    encoding: 'utf8',
    timeout: 600_000,
    maxBuffer: 32 * 1024 * 1024,
  });
}

function requirePass(command, args, label) {
  const result = run(command, args);
  if (result.error || result.status !== 0) throw new Error(`${label}\n${result.stdout}\n${result.stderr}`);
  return result;
}

function artifactHash() {
  const dist = join(temporary, 'dist');
  const files = [];
  const walk = (directory) => {
    for (const entry of readdirSync(directory).sort()) {
      const path = join(directory, entry);
      if (statSync(path).isDirectory()) walk(path);
      else files.push(path);
    }
  };
  walk(dist);
  const hash = createHash('sha256');
  for (const file of files) {
    hash.update(relative(dist, file));
    hash.update(readFileSync(file));
  }
  return hash.digest('hex');
}

const build = () => {
  requirePass('npm', ['run', 'build'], 'production build failed');
  return artifactHash();
};
const test = () => run('npx', ['vitest', 'run', testFile]);
const restore = () => writeFileSync(join(temporary, sourceFile), original);
const skipped = new Set([
  '.git', 'node_modules', 'dist', 'coverage', 'test-results', 'playwright-report',
  'mutation-logs', '__pycache__',
]);
const evidence = {
  recordedAt: new Date().toISOString(),
  baselinePassed: false,
  baselineArtifactSha256: '',
  sourceSha256: createHash('sha256').update(original).digest('hex'),
  mutations: [],
  restored: false,
  restoredArtifactSha256: '',
  allKilled: false,
};

try {
  cpSync(root, temporary, {
    recursive: true,
    filter: (path) => !skipped.has(relative(root, path).split(/[\\/]/)[0]),
  });
  symlinkSync(join(root, 'node_modules'), join(temporary, 'node_modules'), 'dir');
  const baselineTest = test();
  if (baselineTest.status !== 0) throw new Error(`baseline focused test failed\n${baselineTest.stdout}\n${baselineTest.stderr}`);
  evidence.baselinePassed = true;
  evidence.baselineArtifactSha256 = build();
  for (const [name, before, after] of mutations) {
    restore();
    const current = readFileSync(join(temporary, sourceFile), 'utf8');
    if (current.split(before).length !== 2) throw new Error(`${name}: mutation anchor must occur exactly once`);
    writeFileSync(join(temporary, sourceFile), current.replace(before, after));
    const mutantArtifactSha256 = build();
    if (mutantArtifactSha256 === evidence.baselineArtifactSha256) {
      throw new Error(`${name}: production artifact did not change`);
    }
    const result = test();
    const output = (result.stdout + result.stderr).replace(/\x1b\[[0-9;]*m/g, '');
    const owner = owners[name];
    if (result.status === 0 || !output.includes(owner) || !/AssertionError|expected|promise rejected/.test(output)) {
      throw new Error(`${name}: named owner did not kill the mutant\n${output}`);
    }
    evidence.mutations.push({ name, owner, mutantArtifactSha256, killed: true });
    console.log(`KILLED: ${name} (${owner}).`);
  }
  restore();
  const restoredTest = test();
  evidence.restoredArtifactSha256 = build();
  evidence.restored = restoredTest.status === 0
    && evidence.restoredArtifactSha256 === evidence.baselineArtifactSha256
    && readFileSync(join(temporary, sourceFile), 'utf8') === original
    && readFileSync(join(root, sourceFile), 'utf8') === original;
  if (!evidence.restored) throw new Error('restoration did not return the exact source, artifact and passing test');
  evidence.allKilled = evidence.mutations.length === mutations.length;
  console.log(`All ${mutations.length} Challenge mutations were killed; exact artifact and focused tests restored.`);
  writeFileSync(join(root, 'mutation-evidence-challenge.json'), `${JSON.stringify(evidence, null, 2)}\n`);
} finally {
  rmSync(temporary, { recursive: true, force: true });
}
