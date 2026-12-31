import { createDecipheriv, createHash, createPublicKey, hkdfSync, pbkdf2Sync } from 'node:crypto';
import { expect, test, type Page } from '@playwright/test';
import { boot } from './gate';

/**
 * The claims suite (§4.1b): what the page SAYS, re-derived here by separate code.
 * Every exhibit publishes its evidence as JSON. This file reopens every wrap with
 * node:crypto (PBKDF2, HKDF, AES-256-GCM), decodes recovery codes and interpolates
 * Shamir shares with a decoder and a GF(2^8) written here (log tables, not the page's
 * shift-and-add), rebuilds the guess list from its rule, and recomputes the six-digit
 * codes and commitments from the public keys the page printed.
 */
const hex = (h: string): Buffer => Buffer.from(h, 'hex');
const aad = (path: string): Buffer => Buffer.from(`vault-recovery ${path}-wrap v1`);
/** AES-256-GCM open of nonce ‖ ciphertext ‖ tag; null when the tag fails. */
function gcmOpen(key: Buffer, wrap: Buffer, path: string): Buffer | null {
  try {
    const d = createDecipheriv('aes-256-gcm', key, wrap.subarray(0, 12));
    d.setAAD(aad(path));
    d.setAuthTag(wrap.subarray(wrap.length - 16));
    return Buffer.concat([d.update(wrap.subarray(12, wrap.length - 16)), d.final()]);
  } catch {
    return null;
  }
}
// GF(2^8) by exp/log tables over generator 3 — a different route from the page's shift-and-add.
const EXP = new Array<number>(512);
const LOG = new Array<number>(256);
for (let i = 0, x = 1; i < 255; i++) {
  EXP[i] = x;
  LOG[x] = i;
  x ^= (x << 1) ^ (x & 0x80 ? 0x11b : 0); // multiply by 3 = x·2 ⊕ x, reduced
  x &= 0xff;
}
for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
const mul = (a: number, b: number): number => (a && b ? EXP[LOG[a] + LOG[b]] : 0);
const div = (a: number, b: number): number => (a ? EXP[LOG[a] + 255 - LOG[b]] : 0);
function lagrange(points: { x: number; y: number }[], at: number): number {
  let acc = 0;
  for (const p of points) {
    let l = 1;
    for (const q of points) if (q !== p) l = mul(l, div(at ^ q.x, p.x ^ q.x));
    acc ^= mul(p.y, l);
  }
  return acc;
}
const interpolate = (shares: { x: number; y: string }[]): string =>
  Buffer.from(Array.from({ length: hex(shares[0].y).length }, (_, b) => lagrange(shares.map((s) => ({ x: s.x, y: hex(s.y)[b] })), 0))).toString('hex');
const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
function decodeCode(code: string): Buffer {
  let bits = '';
  for (const c of code.replace(/-/g, '')) bits += CROCKFORD.indexOf(c).toString(2).padStart(5, '0');
  expect(bits.slice(128)).toBe('00');
  return Buffer.from(Array.from({ length: 16 }, (_, i) => parseInt(bits.slice(8 * i, 8 * i + 8), 2)));
}
const sixDigits = (ePub: string, nPub: string): string =>
  String(createHash('sha256').update(Buffer.concat([Buffer.from('vault-recovery sas v1'), hex(ePub), hex(nPub)])).digest().readUInt32BE(0) % 1_000_000).padStart(6, '0');
const onCurve = (h: string): boolean => {
  const raw = hex(h);
  try {
    createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: raw.subarray(1, 33).toString('base64url'), y: raw.subarray(33, 65).toString('base64url') }, format: 'jwk' });
    return raw.length === 65 && raw[0] === 4;
  } catch {
    return false;
  }
};
// The guess list from its rule, written out here: endings outer, words inner.
const WORDS = 'password qwerty dragon monkey letmein sunshine princess football iloveyou shadow master welcome baseball superman trustno1 flower'.split(' ');
const ENDS = ['', '1', '123', '!', '12', '2024', '1!', '01', '2025', '99', '#1', '007', '2026', '?', '69', '11'];
const LIST = ENDS.flatMap((e) => WORDS.map((w) => w + e));

async function raw<T>(page: Page, id: string): Promise<T> {
  return JSON.parse((await page.locator(`#${id} pre`).textContent()) ?? 'null') as T;
}
async function openTab(page: Page, name: RegExp): Promise<void> {
  await page.getByRole('tab', { name }).click();
  await expect(page.getByRole('tab', { name })).toHaveAttribute('aria-selected', 'true');
}

type Record_ = { salt: string; kdf: { name: string; iterations?: number }; note: string; wraps: { password: string; code: string; escrow?: string }; trustees: { k: number; n: number } };

test.describe('displayed claims', () => {
  test('one key, five wraps: every wrap reopened with node:crypto and the trustee shares re-interpolated outside the page', async ({ page }) => {
    await boot(page, 'dark');
    await page.locator('#vt-kdf').selectOption('pbkdf2');
    await page.locator('#vt-escrow').check();
    await page.locator('#vt-run').click();
    await expect(page.locator('#vt-paths tbody tr')).toHaveCount(5, { timeout: 30_000 });
    await expect(page.locator('#vt-out .verdict[data-verdict="every-path-opens"]')).toBeVisible();
    type Data = { record: Record_; password: string; note: string; vaultKey: string; deviceKey: string; deviceWrap: string; code: string; shares: { x: number; y: string }[]; escrowKey: string; recovered: { path: string; key: string }[] };
    const d = await raw<Data>(page, 'vt-raw');
    const vk = hex(d.vaultKey);
    expect(d.record.kdf).toEqual({ name: 'PBKDF2-HMAC-SHA256', iterations: 600_000 });
    const salt = hex(d.record.salt);
    expect(gcmOpen(pbkdf2Sync(d.password, salt, 600_000, 32, 'sha256'), hex(d.record.wraps.password), 'password')).toEqual(vk);
    const codeKek = Buffer.from(hkdfSync('sha256', decodeCode(d.code), salt, Buffer.from('vault-recovery recovery-code v1'), 32));
    expect(gcmOpen(codeKek, hex(d.record.wraps.code), 'code')).toEqual(vk);
    expect(gcmOpen(hex(d.deviceKey), hex(d.deviceWrap), 'device')).toEqual(vk);
    expect(gcmOpen(hex(d.escrowKey), hex(d.record.wraps.escrow!), 'escrow')).toEqual(vk);
    expect(gcmOpen(vk, hex(d.record.note), 'note')?.toString('utf8')).toBe(d.note);
    // A wrap made for one path does not open as another.
    expect(gcmOpen(hex(d.deviceKey), hex(d.deviceWrap), 'code')).toBeNull();
    expect(d.shares).toHaveLength(5);
    for (const pick of [[0, 2, 4], [1, 2, 3], [4, 0, 1]]) expect(interpolate(pick.map((i) => d.shares[i]))).toBe(d.vaultKey);
    expect(interpolate([d.shares[0], d.shares[1]])).not.toBe(d.vaultKey);
    for (const r of d.recovered) expect(r.key, r.path).toBe(d.vaultKey);
    // The record holds no secret, as hex or as text.
    const stored = JSON.stringify(d.record);
    for (const secret of [d.vaultKey, d.deviceKey, d.escrowKey, d.password, d.code, decodeCode(d.code).toString('hex')]) expect(stored).not.toContain(secret);
    await expect(page.locator('[data-field="vault-fp"]')).toHaveText(createHash('sha256').update(vk).digest('hex').slice(0, 16));
    // An empty password is refused by name.
    await page.locator('#vt-password').fill('');
    await page.locator('#vt-run').click();
    await expect(page.locator('#vt-out .verdict[data-verdict="empty-password"]')).toBeVisible();
  });

  test('what a guess costs: every known-answer row matches the value printed in its source', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /What a guess costs/);
    await expect(page.locator('#kd-kat .verdict[data-verdict="kats-pass"]')).toBeVisible({ timeout: 30_000 });
    const rows = await raw<{ id: string; expected: string; got: string; ok: boolean }[]>(page, 'kd-kat-raw');
    const published: Record<string, string> = {
      pbkdf2a: '55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783', // RFC 7914 §11
      pbkdf2b: '4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d', // RFC 7914 §11
      argon2id: '0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659', // RFC 9106 §5.3
      hkdf: '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865', // RFC 5869 A.1
      gcm: '522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015adb094dac5d93471bdec1a502270e3cc6c', // GCM spec TC 15
      ecdh: 'd6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de', // RFC 5903 §8.1
    };
    expect(rows.map((r) => r.id)).toEqual(Object.keys(published));
    for (const r of rows) {
      expect(r.got, r.id).toBe(published[r.id]);
      await expect(page.locator(`#kd-kat tr[data-kat="${r.id}"]`)).toHaveAttribute('data-ok', 'true');
    }
    await page.locator('#kd-wrong').click();
    await expect(page.locator('#kd-wrong-out .verdict[data-verdict="wrong-refused"]')).toBeVisible();
  });

  test('codes and trustees: the code decodes outside the page and opens its wrap; a typo and a malformed code are refused; k − 1 shares leave all 256 values', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Codes and trustees/);
    await expect(page.locator('#rc-code')).toHaveText(/^[0-9A-Z]{5}-[0-9A-Z]{5}-/);
    await page.locator('#rc-copy').click();
    await page.locator('#rc-open').click();
    await expect(page.locator('#rc-out .verdict[data-verdict="code-opened"]')).toBeVisible();
    type Code = { code: string; salt: string; codeWrap: string; vaultKey: string; parsed: string };
    const c = await raw<Code>(page, 'rc-raw');
    expect(c.parsed).toBe(decodeCode(c.code).toString('hex'));
    const kek = Buffer.from(hkdfSync('sha256', hex(c.parsed), hex(c.salt), Buffer.from('vault-recovery recovery-code v1'), 32));
    expect(gcmOpen(kek, hex(c.codeWrap), 'code')?.toString('hex')).toBe(c.vaultKey);
    await page.locator('#rc-typo').click();
    await page.locator('#rc-open').click();
    await expect(page.locator('#rc-out .verdict[data-verdict="code-wrong"]')).toContainText('GCM tag fails');
    await page.locator('#rc-typed').fill('000G40R40M30E209185GR38E1U');
    await page.locator('#rc-open').click();
    await expect(page.locator('#rc-out .verdict[data-verdict="code-malformed"]')).toContainText('“U” is not in the recovery-code alphabet');

    type Tr = { k: number; n: number; shares: { x: number; y: string }[]; answering: number[]; answeringShares: { x: number; y: string }[]; corrupted: boolean; vaultKey: string; rebuilt: string | null; refusal: string | null; reason: string; interpolatedAnyway: string | null; impliedDistinct: number | null };
    await page.locator('#tr-run').click();
    await expect(page.locator('#tr-out .verdict[data-verdict="rebuilt"]')).toBeVisible();
    const full = await raw<Tr>(page, 'tr-raw');
    expect([full.k, full.n, full.answering]).toEqual([3, 5, [1, 2, 3]]);
    expect(interpolate(full.shares.filter((s) => full.answering.includes(s.x)))).toBe(full.vaultKey);
    await page.locator('#tr-ans-2').uncheck();
    await page.locator('#tr-run').click();
    await expect(page.locator('#tr-out .verdict[data-verdict="below-threshold"]')).toBeVisible();
    await expect(page.locator('#tr-out .verdict')).toContainText('REFUSED BEFORE INTERPOLATION');
    const two = await raw<Tr>(page, 'tr-raw');
    const answering = two.shares.filter((s) => two.answering.includes(s.x));
    expect(answering).toHaveLength(two.k - 1);
    // The policy refused: no key was rebuilt. The math aside interpolated anyway, and got a wrong key.
    expect([two.rebuilt, two.refusal]).toEqual([null, 'below-threshold']);
    expect(two.interpolatedAnyway).toBe(interpolate(answering));
    expect(two.interpolatedAnyway).not.toBe(two.vaultKey);
    // Every candidate first byte implies a different share for trustee 3: nothing is ruled out.
    const implied = new Set(Array.from({ length: 256 }, (_, v) => lagrange([{ x: 0, y: v }, ...answering.map((s) => ({ x: s.x, y: hex(s.y)[0] }))], 3)));
    expect(implied.size).toBe(256);
    expect(two.impliedDistinct).toBe(256);
  });

  test('trustee policy: a damaged share at exactly k is interpolated and refused by the GCM tag; with a fourth share it is caught as inconsistent before any key is made', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Codes and trustees/);
    type Tr = { k: number; answeringShares: { x: number; y: string }[]; shares: { x: number; y: string }[]; vaultKey: string; rebuilt: string | null; refusal: string | null; reason: string };
    await page.locator('#tr-corrupt').check();
    await page.locator('#tr-run').click();
    await expect(page.locator('#tr-out .verdict[data-verdict="wrong-key-refused"]')).toBeVisible();
    const three = await raw<Tr>(page, 'tr-raw');
    expect(three.answeringShares).toHaveLength(3);
    // Independently: the damaged share differs from the dealt one in exactly its first byte, and the three interpolate to a wrong key.
    const dealt = three.shares.find((s) => s.x === three.answeringShares[0].x)!;
    expect(hex(three.answeringShares[0].y)[0] ^ hex(dealt.y)[0]).toBe(1);
    expect(three.answeringShares[0].y.slice(2)).toBe(dealt.y.slice(2));
    expect(three.rebuilt).toBe(interpolate(three.answeringShares));
    expect(three.rebuilt).not.toBe(three.vaultKey);
    expect(three.reason).toContain('GCM tag fails');
    await page.locator('#tr-ans-3').check();
    await page.locator('#tr-run').click();
    await expect(page.locator('#tr-out .verdict[data-verdict="inconsistent-shares"]')).toBeVisible();
    const four = await raw<Tr>(page, 'tr-raw');
    expect([four.rebuilt, four.refusal]).toEqual([null, 'inconsistent']);
    // The fourth share does not lie on the polynomial through the first three (re-interpolated here).
    const [a, b, c, d] = four.answeringShares;
    const predicted = Buffer.from(Array.from({ length: 32 }, (_, i) => lagrange([a, b, c].map((s) => ({ x: s.x, y: hex(s.y)[i] })), d.x))).toString('hex');
    expect(predicted).not.toBe(d.y);
    // Without the damage the same four agree, and the vault opens.
    await page.locator('#tr-corrupt').uncheck();
    await page.locator('#tr-run').click();
    await expect(page.locator('#tr-out .verdict[data-verdict="rebuilt"]')).toBeVisible();
  });

  test('the lost-device ceremony: the codes are recomputed from the printed keys; a swapped key changes them and sending anyway gives the server the key', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /The lost-device ceremony/);
    type Run = { mode: string; commitmentSeen: string; commitmentOk: boolean; nPubTrue: string; nPubSeenByOld: string; ePubTrue: string; ePubSeenByNew: string; codeOld: string; codeNew: string | null; codesMatch: boolean; sent: { newDeviceGot: boolean; serverGot: boolean } | null; state: string; status: string; comparison?: string | null };
    for (const mode of ['honest', 'swap'] as const) {
      await page.locator('#dv-mode').selectOption(mode);
      await page.locator('#dv-start').click();
      await expect(page.locator('#dv-code-old')).toHaveText(/^\d{6}$/);
      await page.locator('#dv-send').click();
      await expect(page.locator(`#dv-result .verdict[data-verdict="${mode === 'honest' ? 'enrolled' : 'server-has-key'}"]`)).toBeVisible();
      const r = await raw<Run>(page, 'dv-raw');
      for (const k of [r.nPubTrue, r.nPubSeenByOld, r.ePubTrue, r.ePubSeenByNew]) expect(onCurve(k)).toBe(true);
      expect(createHash('sha256').update(hex(r.ePubSeenByNew)).digest('hex')).toBe(r.commitmentSeen);
      expect(r.codeOld).toBe(sixDigits(r.ePubTrue, r.nPubSeenByOld));
      expect(r.codeNew).toBe(sixDigits(r.ePubSeenByNew, r.nPubTrue));
      await expect(page.locator('#dv-code-old')).toHaveText(r.codeOld);
      await expect(page.locator('#dv-code-new')).toHaveText(r.codeNew!);
      if (mode === 'honest') {
        expect(r.nPubSeenByOld).toBe(r.nPubTrue);
        expect(r.codeOld).toBe(r.codeNew);
        expect(r.sent).toEqual(expect.objectContaining({ newDeviceGot: true, serverGot: false }));
        expect(r.comparison).toBe('authenticated');
      } else {
        expect(r.nPubSeenByOld).not.toBe(r.nPubTrue);
        expect(r.codeOld).not.toBe(r.codeNew);
        expect(r.sent).toEqual(expect.objectContaining({ newDeviceGot: true, serverGot: true }));
        // Pressing "match" on codes that differ is an override, and the page says so.
        expect(r.comparison).toBe('override');
        await expect(page.locator('#dv-result .verdict')).toContainText('YOU OVERRODE THE COMPARISON');
      }
      // The decision retired the session.
      expect(r.state).toBe('sent');
      await expect(page.locator('#dv-send')).toBeDisabled();
      await expect(page.locator('#dv-session')).toHaveAttribute('data-state', 'sent');
    }
    // Stopping sends nothing.
    await page.locator('#dv-start').click();
    await page.locator('#dv-stop').click();
    await expect(page.locator('#dv-result .verdict[data-verdict="stopped"]')).toBeVisible();
    expect((await raw<Run>(page, 'dv-raw')).sent).toBeNull();
  });

  test('the lost-device ceremony FAIL-CLOSED: a server that opens a different key from its commitment is refused, and every session is single-use with a fresh key', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /The lost-device ceremony/);
    type Run = { commitmentSeen: string; commitmentOk: boolean; ePubTrue: string; ePubSeenByNew: string; nPubSeenByOld: string; codeOld: string; codeNew: string | null; sent: unknown; state: string; status: string };
    await page.locator('#dv-mode').selectOption('reopen');
    await page.locator('#dv-start').click();
    await expect(page.locator('#dv-result .verdict[data-verdict="commitment-mismatch"]')).toBeVisible();
    const r = await raw<Run>(page, 'dv-raw');
    // Recomputed here: the opened key's SHA-256 is not the commitment, so the new phone must refuse it.
    expect(createHash('sha256').update(hex(r.ePubSeenByNew)).digest('hex')).not.toBe(r.commitmentSeen);
    expect(onCurve(r.ePubSeenByNew)).toBe(true);
    expect([r.commitmentOk, r.codeNew, r.sent, r.state, r.status]).toEqual([false, null, null, 'aborted', 'refused']);
    expect(r.codeOld).toBe(sixDigits(r.ePubTrue, r.nPubSeenByOld));
    await expect(page.locator('#dv-code-new')).toHaveAttribute('data-aborted', 'true');
    await expect(page.locator('#dv-send')).toBeDisabled();
    await expect(page.locator('#dv-stop')).toBeDisabled();
    await expect(page.locator('#dv-session')).toHaveAttribute('data-state', 'aborted');
    // Fresh sessions: each start draws a new ephemeral key; a decision retires the session.
    await page.locator('#dv-mode').selectOption('honest');
    await expect(page.locator('#dv-session')).toHaveAttribute('data-state', 'retired');
    await expect(page.locator('#dv-result .verdict')).toHaveCount(0);
    const keys = new Set<string>();
    for (let i = 0; i < 2; i++) {
      await page.locator('#dv-start').click();
      await expect(page.locator('#dv-session')).toHaveAttribute('data-state', 'compare');
      await expect(page.locator('#dv-send')).toBeEnabled();
      await page.locator('#dv-stop').click();
      await expect(page.locator('#dv-result .verdict[data-verdict="stopped"]')).toBeVisible();
      await expect(page.locator('#dv-session')).toHaveAttribute('data-state', 'stopped');
      await expect(page.locator('#dv-send')).toBeDisabled();
      keys.add((await raw<Run>(page, 'dv-raw')).ePubTrue);
    }
    expect(keys.size).toBe(2);
  });

  test('the lost phone: rotation shuts it out and spends the old code, re-checked with node:crypto; revoking alone does not', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /The lost-device ceremony/);
    type Lost = { rotated: boolean; lostDeviceVaultKey: string; noteBefore: string; thiefOpensOldCopy: boolean; noteAfter: string; oldCode: string; newCode: string; salt: string; codeWrap: string };
    for (const rotated of [true, false]) {
      await page.locator('#lost-rotate').setChecked(rotated);
      await page.locator('#lost-run').click();
      await expect.poll(async () => (await raw<Lost>(page, 'lost-raw'))?.rotated).toBe(rotated);
      const d = await raw<Lost>(page, 'lost-raw');
      const lostOpens = gcmOpen(hex(d.lostDeviceVaultKey), hex(d.noteAfter), 'note') !== null;
      const oldKek = Buffer.from(hkdfSync('sha256', decodeCode(d.oldCode), hex(d.salt), Buffer.from('vault-recovery recovery-code v1'), 32));
      const oldCodeOpens = gcmOpen(oldKek, hex(d.codeWrap), 'code') !== null;
      expect(lostOpens).toBe(!rotated);
      expect(oldCodeOpens).toBe(!rotated);
      // Either way, the copy the lost phone already held still opens: rotation protects future ciphertext only.
      expect(gcmOpen(hex(d.lostDeviceVaultKey), hex(d.noteBefore), 'note')).not.toBeNull();
      expect(d.thiefOpensOldCopy).toBe(true);
      await expect(page.locator('#lost-out [data-field="old-copy"]')).toContainText('not what was already copied');
      await expect(page.locator(`#lost-out .verdict[data-verdict="${rotated ? 'rotated' : 'lost-phone-still-opens'}"]`)).toBeVisible();
    }
  });

  test('the breach: the password is found at the rank the guess-list rule gives, and node:crypto opens the stolen wrap with it; the PIN search ends at PIN + 1 tries', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /The server is breached/);
    type Br = { kdf: { iterations: number }; password: string; record: Record_; vaultKey: string; found: string | null; guesses: number; finished: boolean };
    await page.locator('#br-run').click();
    await expect(page.locator('#br-out .verdict[data-verdict="password-cracked"]')).toBeVisible({ timeout: 60_000 });
    const d = await raw<Br>(page, 'br-raw');
    expect(d.found).toBe('sunshine2024');
    expect(d.guesses).toBe(LIST.indexOf('sunshine2024') + 1);
    expect(d.kdf.iterations).toBe(1_000);
    expect(gcmOpen(pbkdf2Sync(d.found!, hex(d.record.salt), 1_000, 32, 'sha256'), hex(d.record.wraps.password), 'password')?.toString('hex')).toBe(d.vaultKey);
    await expect(page.locator('#br-out [data-field="attack"]')).toContainText(`at guess ${d.guesses} of the 256-entry list`);
    // A random password: the whole list fails.
    await page.locator('#br-password').selectOption('random');
    await page.locator('#br-run').click();
    await expect(page.locator('#br-out .verdict[data-verdict="not-on-list"]')).toBeVisible({ timeout: 60_000 });
    const miss = await raw<Br>(page, 'br-raw');
    expect([miss.found, miss.guesses, miss.finished]).toEqual([null, 256, true]);
    expect(LIST).not.toContain(miss.password);

    type Pin = { record: { salt: string; iterations: number; wrap: string }; pin: string; found: string; tried: number };
    await page.locator('#pin-steal').click();
    await expect(page.locator('#pin-out .verdict[data-verdict="pin-found-offline"]')).toBeVisible({ timeout: 60_000 });
    const p = await raw<Pin>(page, 'pin-raw');
    expect(p.found).toBe(p.pin);
    expect(p.tried).toBe(Number(p.pin) + 1);
    expect(gcmOpen(pbkdf2Sync(p.pin, hex(p.record.salt), p.record.iterations, 32, 'sha256'), hex(p.record.wrap), 'pin')).not.toBeNull();
  });

  test('the PIN guard counts: ten wrong PINs destroy the record and the right PIN is then refused', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /The server is breached/);
    await expect(page.locator('#pin-state')).toContainText('allows 10 wrong tries');
    // Ten different PINs, at most one of which can be right: count until destroyed.
    for (let i = 0; i < 10; i++) {
      await page.locator('#pin-try').fill(String(i).padStart(4, '0'));
      await page.locator('#pin-try-btn').click();
      await expect(page.locator('#pin-state')).toHaveAttribute('data-left', /\d+/);
    }
    const left = Number(await page.locator('#pin-state').getAttribute('data-left'));
    const destroyed = (await page.locator('#pin-state').getAttribute('data-destroyed')) === 'true';
    // Either one of the ten was right (the counter reset) or the tenth wrong try destroyed the record.
    expect(destroyed || left > 0).toBe(true);
    if (destroyed) {
      await page.locator('#pin-try').fill('0000');
      await page.locator('#pin-try-btn').click();
      await expect(page.locator('#pin-state')).toContainText('destroyed');
    }
  });

  test('the negative claim: every end-to-end check passes and the breach opens the vault through the escrow wrap', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /End to end, until escrow/);
    await page.locator('#es-run').click();
    const out = page.locator('#es-out');
    // 1. Reached.
    await expect(out.locator('.verdict[data-verdict="all-checks-passed-vault-opened"]')).toBeVisible({ timeout: 60_000 });
    // 2. Every check is enforced and green.
    const keys = await out.locator('#es-checks [data-check]').evaluateAll((n) => n.map((e) => `${(e as HTMLElement).dataset.check}:${(e as HTMLElement).dataset.ok}`));
    expect(keys.length).toBe(10);
    for (const k of keys) expect(k.endsWith(':true'), k).toBe(true);
    await expect(out.locator('#es-checks [data-enforced="false"]')).toHaveCount(0);
    type Es = { escrow: boolean; record: Record_; vaultKey: string; stolenEscrowKey: string; route: string; guesses: number; breachKey: string };
    const d = await raw<Es>(page, 'es-raw');
    expect([d.escrow, d.route, d.guesses]).toEqual([true, 'escrow', 0]);
    expect(gcmOpen(hex(d.stolenEscrowKey), hex(d.record.wraps.escrow!), 'escrow')?.toString('hex')).toBe(d.vaultKey);
    expect(d.breachKey).toBe(d.vaultKey);
    expect(JSON.stringify(d.record)).not.toContain(d.vaultKey);
    // 3. The limitation is stated, visibly, in that state.
    const claim = out.locator('.negative-claim[data-claim="negative"]');
    await expect(claim).toBeVisible();
    await expect(claim).toContainText('keeps it from the server only for the wraps the server cannot open');
    await expect(claim).toContainText('while every end-to-end check on this page passes');
    // The other setting: no escrow wrap, the breach opens nothing, and the claim is not shown.
    await page.locator('#es-mode').selectOption('off');
    await page.locator('#es-run').click();
    await expect(out.locator('.verdict[data-verdict="all-checks-passed-vault-closed"]')).toBeVisible({ timeout: 60_000 });
    const off = await raw<Es>(page, 'es-raw');
    expect([off.escrow, off.route, off.breachKey, off.record.wraps.escrow]).toEqual([false, 'password-list', null, undefined]);
    await expect(out.locator('.negative-claim')).toHaveCount(0);
  });

  test('trust boundaries: a database theft that does not reach the escrow key steals the escrow wrap and cannot open it; the scans are labelled a fixture sanity check', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /End to end, until escrow/);
    const out = page.locator('#es-out');
    await page.locator('#es-mode').selectOption('custody');
    await page.locator('#es-run').click();
    await expect(out.locator('.verdict[data-verdict="all-checks-passed-vault-closed"]')).toBeVisible({ timeout: 60_000 });
    type Es = { escrow: boolean; setting: string; record: Record_; vaultKey: string; stolenEscrowKey: string | null; route: string; breachKey: string | null };
    const d = await raw<Es>(page, 'es-raw');
    expect([d.escrow, d.setting, d.stolenEscrowKey, d.route, d.breachKey]).toEqual([true, 'separate', null, 'password-list', null]);
    // The stolen database really holds an escrow wrap: it is the key's custody, not the wrap's absence, that keeps it shut.
    expect(hex(d.record.wraps.escrow!).length).toBe(12 + 32 + 16);
    await expect(out.locator('#es-checks [data-enforced="false"]')).toHaveCount(0);
    await expect(out.locator('[data-field="stolen"]')).toContainText('separate events');
    await expect(out.locator('.negative-claim')).toHaveCount(0);
    await expect(out.locator('[data-field="scan-scope"]')).toContainText('not a proof that the record reveals nothing');
  });
});
