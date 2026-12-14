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
const sampleOwner = 'refuses malformed platform samples before exposing an oracle';
const budgetOwner = 'enforces DES-operation and public-call budgets';
const searchOwner = 'accepts an independently searched lower-slice K1||K2';
const owners = {
  'first-pair condition omitted': pairOwner,
  'second-pair condition omitted': pairOwner,
  '15-byte recovery accepted': schemaOwner,
  'seven-byte oracle key accepted': schemaOwner,
  'seven-byte oracle block accepted': schemaOwner,
  'equal sampled keys accepted': sampleOwner,
  'repeated sampled plaintext accepted': sampleOwner,
  '521st DES call accepted': budgetOwner,
  'third public info call accepted': budgetOwner,
  'encrypt oracle decrypts instead': searchOwner,
  'decrypt oracle encrypts instead': searchOwner,
  'returned key halves swapped by checker': searchOwner,
};

const mutations = [
  ['first-pair condition omitted', 'return firstMatch && secondMatch;', 'return (firstMatch || true) && secondMatch;'],
  ['second-pair condition omitted', 'return firstMatch && secondMatch;', 'return firstMatch && (secondMatch || true);'],
  [
    '15-byte recovery accepted',
    "return readBytes(raw, 'recover(oracle)', { exact: 16 });",
    "return readBytes(raw, 'recover(oracle)', { min: 15, max: 16 });",
  ],
  [
    'seven-byte oracle key accepted',
    '    readBytes(raw[0], `${where} key`, { exact: 8 }),',
    '    readBytes(raw[0], `${where} key`, { min: 7, max: 8 }),',
  ],
  [
    'seven-byte oracle block accepted',
    '    readBytes(raw[1], `${where} block`, { exact: 8 }),',
    '    readBytes(raw[1], `${where} block`, { min: 7, max: 8 }),',
  ],
  [
    'equal sampled keys accepted',
    'if (!validIndex(sample.k1Index) || !validIndex(sample.k2Index) || sample.k1Index === sample.k2Index) {',
    'if (!validIndex(sample.k1Index) || !validIndex(sample.k2Index)) {',
  ],
  [
    'repeated sampled plaintext accepted',
    '    bytesEqual(sample.plaintexts[0], sample.plaintexts[1])',
    '    false',
  ],
  ['521st DES call accepted', 'export const CHALLENGE_OPERATION_BUDGET = 520;', 'export const CHALLENGE_OPERATION_BUDGET = 521;'],
  ['third public info call accepted', 'export const CHALLENGE_PUBLIC_LIMIT = 2;', 'export const CHALLENGE_PUBLIC_LIMIT = 3;'],
  [
    'encrypt oracle decrypts instead',
    '          return encryptBlock(key, block);',
    '          return decryptBlock(key, block);',
  ],
  [
    'decrypt oracle encrypts instead',
    '          return decryptBlock(key, block);',
    '          return encryptBlock(key, block);',
  ],
  [
    'returned key halves swapped by checker',
    '      const candidateK1 = answer.slice(0, 8);',
    '      const candidateK1 = answer.slice(8, 16);',
  ],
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
    const output = result.stdout + result.stderr;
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
