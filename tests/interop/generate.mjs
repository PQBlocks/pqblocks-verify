// Node 24.7+ with ML-DSA WebCrypto. Both verification backends are required.
// Pass the directory containing @pqblocks/post-quantum-verify 0.1.0 and its peer.
import assert from 'node:assert/strict';
import { readFile, writeFile } from 'node:fs/promises';
import { resolve, join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { webcrypto, createHash } from 'node:crypto';

const [root, file, mode] = process.argv.slice(2);
if (!root || !file || !['generate', 'check'].includes(mode)) {
  throw Error('Usage: node generate.mjs <js-package-dir> <fixtures.json> generate|check');
}
const meta = JSON.parse(await readFile(join(root, 'package.json'), 'utf8'));
assert.equal(meta.name, '@pqblocks/post-quantum-verify');
assert.equal(meta.version, '0.1.0');
const backends = await Promise.all(['index', 'portable'].map(name =>
  import(pathToFileURL(resolve(root, 'src', name + '.js')).href)));
const { subtle } = webcrypto;
const hex = bytes => Buffer.from(bytes).toString('hex');
function unpack(s) {
  assert.match(s, /^(?:[a-f0-9]{2})*$/);
  return Buffer.from(s, 'hex');
}
function mutate(b) {
  const changed = Buffer.from(b);
  changed[0] ^= 1;
  return changed;
}

const algorithms = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'];
const media = 'application/vnd.pqblocks.release.v1+bin';
// Independent byte concatenation per DSSEv1. Type length counts encoded bytes.
function pae(type, payload) {
  const t = Buffer.from(type, 'utf8');
  return Buffer.concat([Buffer.from('DSSEv1 ' + t.length + ' '), t,
    Buffer.from(' ' + payload.length + ' '), payload]);
}
async function publisher(name) {
  const keys = await subtle.generateKey(name, false, ['sign', 'verify']);
  assert.equal(keys.privateKey.extractable, false);
  const format = name === 'Ed25519' ? 'raw' : 'raw-public';
  const publicKey = hex(await subtle.exportKey(format, keys.publicKey));
  return { publicKey, sign: async input => Buffer.from(await subtle.sign(name, keys.privateKey, input)) };
}

async function generate() {
  const cases = [];
  for (const algorithm of algorithms) {
    const pq = await publisher(algorithm);
    const ed = await publisher('Ed25519');
    const otherPq = await publisher(algorithm);
    const otherEd = await publisher('Ed25519');
    const binary = Buffer.from([0, 255, 32, 10, 13, 128, 65, 0, 254, 127, 2, 0]);
    const frame = pae(media, binary);
    const a = await pq.sign(frame);
    const b = await ed.sign(frame);
    const add = (label, expected, signatures, overrides = {}) => cases.push({
      algorithm, payloadType: media, payload: hex(binary),
      publicKey: pq.publicKey, ed25519PublicKey: ed.publicKey,
      signatures: signatures.map(hex), expected, case: algorithm + '/' + label, ...overrides
    });
    add('binary', true, [a, b]);
    add('reversed', true, [b, a]);
    const empty = pae(media, Buffer.alloc(0));
    add('empty', true, [await pq.sign(empty), await ed.sign(empty)], { payload: '' });
    add('bad-ml-dsa', false, [mutate(a), b]);
    add('bad-ed25519', false, [a, mutate(b)]);
    add('wrong-ml-dsa-pin', false, [a, b], { publicKey: otherPq.publicKey });
    add('wrong-ed25519-pin', false, [a, b], { ed25519PublicKey: otherEd.publicKey });
    add('stripped-ed25519', false, [a]);
    add('stripped-ml-dsa', false, [b]);
    add('extra-signature', false, [a, b, b]);
    add('duplicate-ed25519', false, [b, b]);
    add('wrong-media-type', false, [a, b], { payloadType: media.replace('v1', 'v2') });
    add('changed-payload', false, [a, b], { payload: hex(mutate(binary)) });
    add('unframed-ml-dsa', false, [await pq.sign(binary), b]);
    add('unframed-ed25519', false, [a, await ed.sign(binary)]);
  }
  return cases;
}

async function verify(cases) {
  assert.equal(cases.length, 45);
  assert.equal(new Set(cases.map(t => t.case)).size, cases.length);
  for (const name of algorithms) {
    const subset = cases.filter(t => t.algorithm === name);
    assert.equal(subset.length, 15);
    assert.equal(subset.filter(t => t.expected).length, 3);
  }
  for (const row of cases) {
    const input = {
      algorithm: row.algorithm, payloadType: row.payloadType, payload: unpack(row.payload),
      publicKey: unpack(row.publicKey), ed25519PublicKey: unpack(row.ed25519PublicKey),
      signatures: row.signatures.map(unpack)
    };
    for (const backend of backends) {
      assert.equal(await backend.verifyArtifact(input), row.expected, row.case);
    }
  }
}

if (mode === 'generate') {
  const cases = await generate();
  await verify(cases);
  await writeFile(file, JSON.stringify(cases, null, 2) + '\n', { flag: 'wx' });
}
const bytes = await readFile(file);
await verify(JSON.parse(bytes));
console.log('Native 45/45, portable 45/45. SHA-256', createHash('sha256').update(bytes).digest('hex'));
