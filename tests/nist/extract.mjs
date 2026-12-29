// Pass the directory containing the two NIST ACVP files from NOTICE.md.
import { readFileSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import assert from 'node:assert/strict';

function groups(name, digest) {
  const data = readFileSync(join(process.argv[2], name));
  assert.equal(createHash('sha256').update(data).digest('hex'), digest);
  return JSON.parse(data).testGroups;
}
const input = groups('prompt.json', 'c079f98addbde09bb8a577fa37683fa592a32e82ea116f1de21c91eda8c8c9bb');
const expected = groups('expectedResults.json', '09404115e6ae01df4d7da39d26923f5e7d0f4f4aa8337968e06151ec322e4013');
const cases = [];
for (const {parameterSet, tgId, tests, signatureInterface, preHash} of input) {
  if (signatureInterface !== 'external' || preHash !== 'pure') continue;
  const results = expected.find(g => g.tgId === tgId).tests;
  for (const t of tests) {
    const {testPassed} = results.find(r => r.tcId === t.tcId);
    cases.push({parameterSet, tgId, ...t, testPassed});
  }
}
assert.equal(cases.length, 45);
writeFileSync(new URL('sigver.json', import.meta.url), JSON.stringify(cases, null, 2) + '\n');
