#!/usr/bin/env node
/*
 * Mutation runner (§4.1c). Every mutation is a CONCRETE PATCH — file, an anchor
 * that must occur exactly once, its replacement — never a sentence. A KILL is
 * defined by four rules, all enforced here:
 *   1. the owning test PASSED unmutated, in this same run;
 *   2. the patch actually CHANGED the file (anchor found exactly once);
 *   3. the run served the MUTATED code — the built bundle's hash moved;
 *   4. a patch that does not compile is DOES NOT BUILD, never a kill.
 * A red run whose output is a build error, a server that never started or a
 * refused connection is classified, not counted. Playwright runs with CI=1 so
 * `reuseExistingServer` is off and no stale server can answer.
 *
 * The records in mutations/observed.json are written by this script from what
 * it ran. Nothing in that file is typed by hand.
 *
 * Usage: node scripts/mutate.mjs            all mutations
 *        node scripts/mutate.mjs M03 M07    selected ids
 */
import { execSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync, readdirSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { stripVTControlCharacters } from 'node:util';

// Both runners treat the name as a REGULAR EXPRESSION. An unescaped "[00]" in a
// test name once matched nothing, ran zero tests and passed — the §4.1e hazard —
// so names are escaped here AND every owner run must report a nonzero count.
const re = (name) => name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const UNIT = (name) => `npx vitest run -t ${JSON.stringify(re(name))}`;
// --retries=0: a retry that passes on a lucky draw would read as a survivor.
const CLAIM = (name) => `npx playwright test --project=claims --retries=0 -g ${JSON.stringify(re(name))}`;
const A11Y = `npx playwright test --project=a11y --retries=0 -g "dark theme$"`;

export const MUTATIONS = [
  {
    id: 'M01', what: 'PBKDF2 runs at most 1,000 iterations whatever the record says (the vault and the breach)',
    file: 'src/vault/kdf.ts',
    anchor: "deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: buf(salt), iterations }, base, 8 * length)",
    replace: "deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: buf(salt), iterations: Math.min(iterations, 1000) }, base, 8 * length)",
    owner: CLAIM('one key, five wraps: every wrap reopened with node:crypto'),
  },
  {
    id: 'M02', what: 'Argon2id drops its associated data',
    file: 'src/vault/kdf.ts',
    anchor: "    ...(params.ad ? { personalization: params.ad } : {}),\n",
    replace: '',
    owner: CLAIM('what a guess costs: every known-answer row matches'),
  },
  {
    id: 'M03', what: 'the recovery-code KEK uses a different HKDF info string',
    file: 'src/vault/code.ts',
    anchor: 'hkdf(code, salt, utf8(CODE_INFO))',
    replace: "hkdf(code, salt, utf8(CODE_INFO + ' '))",
    owner: CLAIM('codes and trustees: the code decodes outside the page'),
  },
  {
    id: 'M04', what: 'the recovery code is encoded without its two padding bits',
    file: 'src/vault/code.ts',
    anchor: '  n <<= 2n; // two zero padding bits\n',
    replace: '',
    owner: UNIT('encodes 00…0f and 16 × ff'),
  },
  {
    id: 'M05', what: 'the code parser accepts non-zero padding bits',
    file: 'src/vault/code.ts',
    anchor: 'if ((n & 3n) !== 0n) return',
    replace: 'if ((n & 3n) === 4n) return',
    owner: UNIT('FAIL-CLOSED: wrong length, a letter outside the alphabet and non-zero padding bits'),
  },
  {
    id: 'M06', what: 'GF(2^8) reduces by the wrong polynomial',
    file: 'src/vault/shamir.ts',
    anchor: '    if (hi) a ^= 0x1b;',
    replace: '    if (hi) a ^= 0x1d;',
    owner: CLAIM('one key, five wraps: every wrap reopened with node:crypto'),
  },
  {
    id: 'M07', what: 'Lagrange interpolation with a wrong denominator',
    file: 'src/vault/shamir.ts',
    anchor: '      den = gmul(den, sm.x ^ sj.x);',
    replace: '      den = gmul(den, sm.x);',
    owner: CLAIM('codes and trustees: the code decodes outside the page'),
  },
  {
    id: 'M08', what: 'combine accepts the same trustee twice',
    file: 'src/vault/shamir.ts',
    anchor: 'if (shares.length === 0 || new Set(xs).size !== xs.length || xs.some(',
    replace: 'if (shares.length === 0 || xs.some(',
    owner: UNIT('FAIL-CLOSED: duplicate trustees, x = 0 and unequal lengths are refused'),
  },
  {
    id: 'M09', what: 'the six-digit code hashes the old phone’s key only',
    file: 'src/vault/ceremony.ts',
    anchor: 'const d = await sha256(concat(utf8(SAS_LABEL), ePub, nPub));',
    replace: 'const d = await sha256(concat(utf8(SAS_LABEL), ePub, nPub.subarray(0, 0)));',
    owner: CLAIM('the lost-device ceremony: the codes are recomputed from the printed keys'),
  },
  {
    id: 'M10', what: 'the old phone wraps to the true new key even when the server swapped it (the relay is never fooled)',
    file: 'src/vault/ceremony.ts',
    anchor: 'const k = await transferKey(await ecdh(oldEph.pair.privateKey, nPubSeenByOld), oldEph.pub, nPubSeenByOld);',
    replace: 'const k = await transferKey(await ecdh(oldEph.pair.privateKey, fresh.pub), oldEph.pub, fresh.pub);',
    owner: CLAIM('the lost-device ceremony: the codes are recomputed from the printed keys'),
  },
  {
    id: 'M11', what: 'rotation keeps the old vault key',
    file: 'src/vault/vault.ts',
    anchor: 'const next = await createVault({ ...v.options, note: fromUtf8(plain) }, random, newDeviceName);',
    replace: 'const next = await createVault({ ...v.options, note: fromUtf8(plain) }, (n) => (n === 32 ? v.vaultKey.slice() : random(n)), newDeviceName);',
    owner: CLAIM('the lost phone: rotation shuts it out'),
  },
  {
    id: 'M12', what: 'the dictionary attack skips the first entry of the list',
    file: 'src/vault/breach.ts',
    anchor: '  for (const word of list.slice(0, max)) {',
    replace: '  for (const word of list.slice(1, max)) {',
    owner: CLAIM('the breach: the password is found at the rank the guess-list rule gives'),
  },
  {
    id: 'M13', what: 'the PIN guard never locks',
    file: 'src/vault/breach.ts',
    anchor: '    if (this.attempts >= PIN_LIMIT) {',
    replace: '    if (this.attempts >= PIN_LIMIT * 100) {',
    owner: UNIT('a PIN guard: ten wrong PINs destroy the record'),
  },
  {
    id: 'M14', what: 'the breach does not reach the escrow key (the fixture’s breach opens nothing)',
    file: 'src/vault/fixture.ts',
    anchor: "  const stolen = { record: v.record, escrowKey: setting === 'same-servers' ? v.escrowKey : null };",
    replace: "  const stolen = { record: v.record, escrowKey: setting === 'same-servers' ? null : null };",
    owner: CLAIM('the negative claim: every end-to-end check passes'),
  },
  {
    id: 'M15', what: 'negative-claim statement removed from the fixture (§4.1d bite, assertion 3)',
    file: 'src/ui/escrowPanel.ts',
    anchor: "        ? h('div', { class: 'negative-claim', 'data-claim': 'negative' }, h('p', { class: 'negative-claim-title' }, 'What wrapping the key on your devices does NOT guarantee'), h('p', {}, NEGATIVE_CLAIM))\n",
    replace: "        ? h('div', { class: 'negative-claim', 'data-claim': 'negative' }, h('p', { class: 'negative-claim-title' }, 'What wrapping the key on your devices does NOT guarantee'))\n",
    owner: CLAIM('the negative claim: every end-to-end check passes'),
  },
  {
    id: 'M16', what: 'a check inside the fixture not enforced: the note’s seal (§4.1d bite, assertion 2)',
    file: 'src/vault/fixture.ts',
    anchor: "    { key: 'note-sealed', ok: wrong === null, enforced: true,",
    replace: "    { key: 'note-sealed', ok: wrong === null, enforced: false,",
    owner: CLAIM('the negative claim: every end-to-end check passes'),
  },
  {
    id: 'M17', what: 'gate bite: muted text token darkened below 4.5:1',
    file: 'src/style.css',
    anchor: '--text-dim: #b3bdc8;',
    replace: '--text-dim: #4a525c;',
    owner: A11Y,
  },
  // ── Review fixes, 31 Dec 2026 (docs/review-2026-12-31.md) ──────────────────
  {
    id: 'M18', what: 'V1: the new device accepts an opened key that does not match the commitment',
    file: 'src/vault/ceremony.ts',
    anchor: 'const commitmentOk = equal(await commit(ePubSeenByNew), commitmentToNew);',
    replace: "const commitmentOk = equal(await commit(ePubSeenByNew), commitmentToNew) || mode === 'reopen';",
    owner: CLAIM('the lost-device ceremony FAIL-CLOSED: a server that opens a different key'),
  },
  {
    id: 'M19', what: 'V1: anything but "codes-differ" sends the key (no explicit confirmation needed)',
    file: 'src/vault/ceremony.ts',
    anchor: "      if (decision !== 'codes-match' && decision !== 'codes-differ') return refuse(CEREMONY_REFUSAL.noConfirmation);\n",
    replace: '',
    owner: UNIT('FAIL-CLOSED: refusal without confirmation'),
  },
  {
    id: 'M20', what: 'V1: a decided session is not retired (it keeps its ephemeral key and can send again)',
    file: 'src/vault/ceremony.ts',
    anchor: "      oldEph = null;\n      if (decision === 'codes-differ') {",
    replace: "      if (decision === 'codes-differ') {",
    prelude: { anchor: "      state = 'sent';", replace: "      state = 'compare';" },
    owner: UNIT('FAIL-CLOSED: session retirement'),
  },
  {
    id: 'M21', what: 'V2: the threshold policy is not enforced (k − 1 shares are interpolated)',
    file: 'src/vault/vault.ts',
    anchor: "  if (xs.size < k) return refuse('below-threshold',",
    replace: "  if (xs.size < 1) return refuse('below-threshold',",
    owner: CLAIM('codes and trustees: the code decodes outside the page'),
  },
  {
    id: 'M22', what: 'V2: a duplicated trustee is not refused by the policy',
    file: 'src/vault/vault.ts',
    anchor: "  if (xs.size !== shares.length) return refuse('duplicate',",
    replace: "  if (shares.length < 0 && xs.size !== shares.length) return refuse('duplicate',",
    owner: UNIT('FAIL-CLOSED: a duplicated trustee is refused'),
  },
  {
    id: 'M23', what: 'V2: shares beyond k are not checked against the first k',
    file: 'src/vault/vault.ts',
    anchor: '    if (!equal(interpolateAt(basis, extra.x), extra.y)) {',
    replace: '    if (!equal(interpolateAt(basis, extra.x), interpolateAt(basis, extra.x))) {',
    owner: CLAIM('trustee policy: a damaged share at exactly k'),
  },
  {
    id: 'M24', what: 'V2: a share naming a trustee beyond n is accepted',
    file: 'src/vault/vault.ts',
    anchor: '    if (!Number.isInteger(s.x) || s.x < 1 || s.x > n) return refuse(',
    replace: '    if (!Number.isInteger(s.x) || s.x < 1 || s.x > 255) return refuse(',
    owner: UNIT('FAIL-CLOSED: malformed shares'),
  },
  {
    id: 'M25', what: 'V3: a database breach reaches the escrow key even when it is kept in separate custody',
    file: 'src/vault/fixture.ts',
    anchor: "escrowKey: setting === 'same-servers' ? v.escrowKey : null };",
    replace: "escrowKey: setting !== 'off' ? v.escrowKey : null };",
    owner: CLAIM('trust boundaries: a database theft that does not reach the escrow key'),
  },
  {
    id: 'M26', what: 'V3: the lost phone’s already-copied note is tested against the rotated ciphertext',
    file: 'src/ui/devicePanel.ts',
    anchor: "const thiefOpensOldCopy = (await open(thiefKey, fromHex(v.record.note), 'note')) !== null;",
    replace: "const thiefOpensOldCopy = (await open(thiefKey, fromHex(next.record.note), 'note')) !== null;",
    owner: CLAIM('the lost phone: rotation shuts it out'),
  },
];

// Vitest colours its summary even through a pipe, and the colour codes sit between
// "Tests" and the count. Strip them here, before anything parses the output.
const sh = (cmd) => {
  try {
    return { ok: true, out: stripVTControlCharacters(execSync(cmd, { encoding: 'utf8', stdio: 'pipe', env: { ...process.env, CI: '1' }, maxBuffer: 64 << 20 })) };
  } catch (e) {
    return { ok: false, out: stripVTControlCharacters(`${e.stdout ?? ''}${e.stderr ?? ''}`) };
  }
};
const bundleHash = () => {
  const dir = join('dist', 'assets');
  const h = createHash('md5');
  for (const f of readdirSync(dir).sort()) h.update(f).update(readFileSync(join(dir, f)));
  return h.digest('hex');
};
/** Tests actually executed, from the runner's own summary line; 0 means the run proved nothing. */
const testsRan = (out) => {
  const v = /Tests\s+(?:\d+ failed \| )?(\d+) passed/.exec(out) ?? /Tests\s+(\d+) failed/.exec(out);
  const p = /(\d+) passed \(/.exec(out) ?? /(\d+) failed/.exec(out);
  return Number((v ?? p)?.[1] ?? 0);
};
const INFRA = /webServer|ECONNREFUSED|was not able to start|Error: Cannot find module|error TS\d+/;

const wanted = process.argv.slice(2);
const list = wanted.length ? MUTATIONS.filter((m) => wanted.includes(m.id)) : MUTATIONS;

const build0 = sh('npm run build');
if (!build0.ok) throw new Error('baseline build fails; refusing to mutate');
const baseHash = bundleHash();
const ownerBaseline = new Map();
for (const owner of new Set(list.map((m) => m.owner))) {
  const r = sh(owner);
  const n = testsRan(r.out);
  ownerBaseline.set(owner, r.ok && n > 0);
  console.log(`baseline ${r.ok ? 'PASS' : 'FAIL'} (${n} test${n === 1 ? '' : 's'})  ${owner}`);
}

const records = [];
for (const m of list) {
  const src = readFileSync(m.file, 'utf8');
  const count = src.split(m.anchor).length - 1;
  const rec = { id: m.id, what: m.what, file: m.file, owner: m.owner, ownerPassedUnmutated: ownerBaseline.get(m.owner) };
  if (count !== 1) {
    records.push({ ...rec, result: `ANCHOR FOUND ${count} TIMES` });
    console.log(`${m.id} ANCHOR FOUND ${count} TIMES`);
    continue;
  }
  let mutated = src.replace(m.anchor, m.replace);
  if (m.prelude) mutated = mutated.replace(m.prelude.anchor, m.prelude.replace);
  writeFileSync(m.file, mutated);
  try {
    const b = sh('npm run build');
    if (!b.ok) {
      records.push({ ...rec, result: 'DOES NOT BUILD' });
      console.log(`${m.id} DOES NOT BUILD`);
      continue;
    }
    const h = bundleHash();
    const t = sh(m.owner);
    const infra = !t.ok && INFRA.test(t.out);
    const killed = rec.ownerPassedUnmutated && h !== baseHash && !t.ok && !infra;
    const result = killed ? 'KILLED' : infra ? 'INCONCLUSIVE (infrastructure failure)' : h === baseHash ? 'INCONCLUSIVE (bundle unchanged)' : 'SURVIVED';
    const failLine = t.out.split('\n').find((l) => /✘|FAIL|AssertionError|Expected|expect\(/.test(l)) ?? '';
    records.push({ ...rec, bundleHashChanged: h !== baseHash, ownerFailedMutated: !t.ok, result, evidence: failLine.trim().slice(0, 240) });
    console.log(`${m.id} ${result}  ${m.what}`);
  } finally {
    writeFileSync(m.file, src);
  }
}
const restored = sh('npm run build');
const restoredHash = restored.ok ? bundleHash() : 'BUILD FAILED';
const summary = {
  ranAt: new Date().toISOString(),
  baselineBundle: baseHash,
  restoredBundleMatches: restoredHash === baseHash,
  killed: records.filter((r) => r.result === 'KILLED').length,
  total: records.length,
  records,
};
mkdirSync('mutations', { recursive: true });
if (!wanted.length) writeFileSync('mutations/observed.json', JSON.stringify(summary, null, 2) + '\n');
console.log(`\n${summary.killed}/${summary.total} killed; restored bundle matches baseline: ${summary.restoredBundleMatches}`);
if (summary.killed !== summary.total || !summary.restoredBundleMatches) process.exit(1);
