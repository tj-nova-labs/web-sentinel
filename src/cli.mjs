#!/usr/bin/env node
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { generateBundle } from './generators.mjs';
import { simulate, formatRows, DEMO_POLICY } from './simulate.mjs';

const [command = 'help', input = '', output = 'sentinel-bundle'] = process.argv.slice(2);
if (command === '--version' || command === '-v' || command === 'version') {
  const pkg = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'));
  console.log(`web-sentinel ${pkg.version}`);
} else if (command === 'generate') {
  const policy = input ? JSON.parse(await readFile(resolve(input), 'utf8')) : {};
  const bundle = generateBundle(policy), root = resolve(output);
  await mkdir(root, { recursive: true });
  for (const [name, value] of Object.entries(bundle.files)) await writeFile(resolve(root, name), value, 'utf8');
  await writeFile(resolve(root, 'BUNDLE_RECEIPT.json'), JSON.stringify({ ...bundle, files: Object.keys(bundle.files) }, null, 2) + '\n', 'utf8');
  console.log(JSON.stringify({ ok: true, output: root, hashes: bundle.hashes }));
} else if (command === 'simulate') {
  const policy = input ? JSON.parse(await readFile(resolve(input), 'utf8')) : DEMO_POLICY;
  console.log(formatRows(await simulate(policy)));
} else if (command === 'verify') {
  const bundle = generateBundle({});
  console.log(JSON.stringify({ ok: true, schema: bundle.schema, adapters: bundle.capabilities, files: Object.keys(bundle.files).length }));
} else {
  console.log('Usage: web-sentinel simulate [policy.json] | generate [policy.json] [output-directory] | verify | --version');
}
