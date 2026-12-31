#!/usr/bin/env node
/*
 * The Python starter and solutions ship in two places: the page (src/student-challenge.ts) and the
 * kit (python/starters, python/solutions). This script copies the page's constants into the kit
 * (`write`) or fails when they differ (`check`), so the two can never drift.
 */
import { readFileSync, writeFileSync } from 'node:fs';

const source = readFileSync('src/student-challenge.ts', 'utf8');
const constant = (name) => {
  const m = new RegExp(`export const ${name} = \`([\\s\\S]*?)\`;`).exec(source);
  if (!m) throw new Error(`${name} not found in src/student-challenge.ts`);
  return m[1].replace(/\\`/g, '`').replace(/\\\$/g, '$');
};
const files = {
  'python/starters/recover.py': constant('PYTHON_STARTER'),
  'python/solutions/worked.py': constant('PYTHON_WORKED'),
  'python/solutions/control.py': constant('PYTHON_CONTROL'),
};
const mode = process.argv[2] ?? 'check';
let stale = 0;
for (const [file, text] of Object.entries(files)) {
  if (mode === 'write') writeFileSync(file, text);
  else if (readFileSync(file, 'utf8') !== text) {
    console.error(`${file} differs from src/student-challenge.ts; run node scripts/sync-python.mjs write`);
    stale++;
  }
}
if (stale) process.exit(1);
console.log(`Python kit programs ${mode === 'write' ? 'written' : 'match the page'}: ${Object.keys(files).length} files.`);
