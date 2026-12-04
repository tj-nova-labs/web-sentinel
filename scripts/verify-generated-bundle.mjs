import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';

const root = resolve(process.argv[2] || 'evidence/generated-bundle');
const receipt = JSON.parse(await readFile(resolve(root, 'BUNDLE_RECEIPT.json'), 'utf8'));
const results = [];
for (const name of receipt.files) {
  const actual = createHash('sha256').update(await readFile(resolve(root, name))).digest('hex');
  results.push({ name, expected: receipt.hashes[name], actual, pass: actual === receipt.hashes[name] });
}
const failures = results.filter(result => !result.pass);
console.log(JSON.stringify({ status: failures.length ? 'FAIL' : 'PASS', generatorVersion: receipt.generatorVersion, inputHash: receipt.inputHash, results }));
if (failures.length) process.exit(1);
