import { describe, expect, it } from 'vitest';
import { fromHex, toHex, utf8, type Bytes } from './bytes';
import { open, seal } from './aead';
import { codeKek, encodeCode, groupCode, parseCode } from './code';
import { createHash } from 'node:crypto';
import { CEREMONY_REFUSAL, commit, sas, startCeremony, type Decision } from './ceremony';
import { GUESS_LIST } from './guesslist';
import { runKats } from './kat';
import { combine, evalPoly, gmul, impliedMissingShares, split, type Share } from './shamir';
import { createVault, recoverWithCode, recoverWithDevice, recoverWithEscrow, recoverWithPassword, recoverWithTrustees, rotate, scanRecord } from './vault';
import { dictionaryAttack, PinGuard, pinRecord, searchPins } from './breach';
import { seededBytes } from '../testing/seeded';

const FAST = { name: 'PBKDF2-HMAC-SHA256', iterations: 1_000 } as const;
const options = { password: 'sunshine2024', note: 'Grandma’s recipe: two cups of flour.', kdf: FAST, k: 3, n: 5, escrow: true };

describe('Published vectors (acceptance checks A–E, copied from their sources)', () => {
  it('every in-page KAT matches the value printed in its source', async () => {
    const want: Record<string, string> = {
      // RFC 7914 §11
      pbkdf2a: '55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783',
      pbkdf2b: '4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d',
      // RFC 9106 §5.3
      argon2id: '0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659',
      // RFC 5869 A.1
      hkdf: '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865',
      // GCM specification, test case 15: C ‖ T
      gcm: '522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015adb094dac5d93471bdec1a502270e3cc6c',
      // RFC 5903 §8.1, girx
      ecdh: 'd6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de',
    };
    const rows = await runKats();
    expect(rows.map((r) => r.id)).toEqual(Object.keys(want));
    for (const r of rows) {
      expect(r.got, r.id).toBe(want[r.id]);
      expect(r.ok).toBe(true);
    }
  }, 60_000);
});

describe('Recovery codes (check F, H)', () => {
  it('encodes 00…0f and 16 × ff as computed by a separate script, and round-trips', () => {
    expect(encodeCode(Uint8Array.from({ length: 16 }, (_, i) => i))).toBe('000G40R40M30E209185GR38E1W');
    expect(encodeCode(new Uint8Array(16).fill(255))).toBe('ZZZZZZZZZZZZZZZZZZZZZZZZZW');
    const random = seededBytes(9)(16);
    const parsed = parseCode(groupCode(encodeCode(random)).toLowerCase());
    expect(parsed.ok && toHex(parsed.bytes)).toBe(toHex(random));
  });
  it('FAIL-CLOSED: wrong length, a letter outside the alphabet and non-zero padding bits are refused; I, L and O are read as 1, 1 and 0', () => {
    expect(parseCode('000G40R40M30E209185GR38E1')).toEqual({ ok: false, reason: 'A recovery code has 26 characters; this has 25.' });
    expect(parseCode('000G40R40M30E209185GR38E1U').ok).toBe(false);
    expect((parseCode('000G40R40M30E209185GR38E1U') as { reason: string }).reason).toContain('“U”');
    expect((parseCode('000G40R40M30E209185GR38E1X') as { reason: string }).reason).toContain('padding bits');
    const aliased = parseCode('OOOG4OR4OM3OE2O9185GR38EIW'.replace('I', 'L'));
    expect(aliased.ok && toHex(aliased.bytes)).toBe('000102030405060708090a0b0c0d0e0f');
  });
  it('the KEK is HKDF-SHA256(code, salt, "vault-recovery recovery-code v1"), as a separate HMAC script computed', async () => {
    const kek = await codeKek(Uint8Array.from({ length: 16 }, (_, i) => i), new Uint8Array(16).fill(0xaa));
    expect(toHex(kek)).toBe('086686f1fbb9b2d19da2ebddd46e96f3cb3dc54334548d63661c0adf74a2eb6e');
  });
});

describe('Shamir over GF(2^8) (check G)', () => {
  it('multiplication matches FIPS 197 §4.2 and an independent bit-by-bit product', () => {
    expect(gmul(0x53, 0xca)).toBe(0x01);
    expect(gmul(0x57, 0x83)).toBe(0xc1); // FIPS 197 §4.2
    // A second route: carry-less product, then reduce by 0x11b from the top bit down.
    const slow = (a: number, b: number): number => {
      let p = 0;
      for (let i = 0; i < 8; i++) if ((b >> i) & 1) p ^= a << i;
      for (let i = 14; i >= 8; i--) if ((p >> i) & 1) p ^= 0x11b << (i - 8);
      return p;
    };
    for (let a = 0; a < 256; a += 7) for (let b = 0; b < 256; b += 5) expect(gmul(a, b)).toBe(slow(a, b));
  });
  it('the worked example: secret 53 ca, coefficients 11 07 → shares 42cd, 71c4, 60c3; any two rebuild 53ca', () => {
    const c = [[0x53, 0x11], [0xca, 0x07]];
    const shares = [1, 2, 3].map((x) => ({ x, y: Uint8Array.from(c, (p) => evalPoly(p, x)) }));
    expect(shares.map((s) => toHex(s.y))).toEqual(['42cd', '71c4', '60c3']);
    for (const pair of [[0, 1], [0, 2], [1, 2]]) expect(toHex(combine(pair.map((i) => shares[i])))).toBe('53ca');
    expect(toHex(combine([shares[0]]))).not.toBe('53ca');
  });
  it('any k of n rebuild a 32-byte key; k − 1 leave all 256 values of a byte possible, each matched by a different missing share', () => {
    const secret = seededBytes(3)(32);
    const { shares } = split(secret, 3, 5, seededBytes(4));
    for (const pick of [[0, 1, 2], [4, 2, 0], [1, 3, 4]]) expect(toHex(combine(pick.map((i) => shares[i])))).toBe(toHex(secret));
    expect(toHex(combine([shares[0], shares[1]]))).not.toBe(toHex(secret));
    const implied = impliedMissingShares([shares[0], shares[1]], 0, 3);
    expect(new Set(implied).size).toBe(256);
    expect(implied[secret[0]]).toBe(shares[2].y[0]);
  });
  it('FAIL-CLOSED: duplicate trustees, x = 0 and unequal lengths are refused', () => {
    const { shares } = split(new Uint8Array(4), 2, 3, seededBytes(1));
    expect(() => combine([shares[0], shares[0]])).toThrow('distinct x');
    expect(() => combine([{ x: 0, y: new Uint8Array(4) }, shares[1]])).toThrow('distinct x');
    expect(() => combine([shares[0], { x: 9, y: new Uint8Array(3) }])).toThrow('equal lengths');
  });
});

describe('The vault and its five paths', () => {
  it('every path opens the same vault key and the note; the record holds no key, password or code', async () => {
    const v = await createVault(options, seededBytes(11));
    const runs = [
      await recoverWithDevice(v.record, v.device.key, v.device.wrap),
      await recoverWithPassword(v.record, 'sunshine2024'),
      await recoverWithCode(v.record, groupCode(v.code)),
      await recoverWithTrustees(v.record, [v.shares[4], v.shares[0], v.shares[2]]),
      await recoverWithEscrow(v.record, v.escrowKey),
    ];
    for (const r of runs) {
      expect(toHex(r.key!), r.path).toBe(toHex(v.vaultKey));
      expect(r.note).toBe(options.note);
    }
    expect(scanRecord(v)).toEqual({ vaultKey: true, password: true, code: true, deviceKey: true });
    expect(v.record.wraps.escrow).toBeDefined();
    expect((await createVault({ ...options, escrow: false }, seededBytes(12))).record.wraps.escrow).toBeUndefined();
  }, 60_000);
  it('FAIL-CLOSED: a wrong password, a mistyped code, two of three trustees, an escrow-less vault and an empty password are each refused by name', async () => {
    const v = await createVault(options, seededBytes(13));
    expect((await recoverWithPassword(v.record, 'sunshine2025')).reason).toBe('Wrong password: the password wrap’s GCM tag fails.');
    const typo = v.code.slice(0, 3) + (v.code[3] === 'A' ? 'B' : 'A') + v.code.slice(4);
    expect((await recoverWithCode(v.record, typo)).key).toBeNull();
    const two = await recoverWithTrustees(v.record, [v.shares[0], v.shares[1]]);
    expect(two.note).toBeNull();
    expect(two.refusal).toBe('below-threshold');
    const none = await createVault({ ...options, escrow: false }, seededBytes(14));
    expect((await recoverWithEscrow(none.record, new Uint8Array(32))).reason).toBe('This vault has no escrow wrap.');
    await expect(createVault({ ...options, password: '' })).rejects.toThrow('EMPTY_PASSWORD');
    // A wrap made for one path does not open as another, even under the same key.
    const w = await seal(v.vaultKey, utf8('x'), 'device', seededBytes(1));
    expect(await open(v.vaultKey, w, 'code')).toBeNull();
  }, 60_000);
  it('rotation: after it, the lost device’s copy of the old key opens nothing', async () => {
    const v = await createVault(options, seededBytes(15));
    const next = await rotate(v, 'New phone', seededBytes(16));
    expect(await open(v.vaultKey, fromHex(next.record.note), 'note')).toBeNull();
    expect((await recoverWithPassword(next.record, 'sunshine2024')).note).toBe(options.note);
    expect(next.code).not.toBe(v.code);
    expect(next.record.devices).toEqual(['New phone']);
  }, 60_000);
});

describe('The lost-device ceremony (check I)', () => {
  it('the six-digit code and the commitment for RFC 5903’s two public keys match a separate script', async () => {
    const gi = fromHex('04dad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c37725811805271a0461cdb8252d61f1c456fa3e59ab1f45b33accf5f58389e0577b8990bb3');
    const gr = fromHex('04d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf6356fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872ab');
    expect(await sas(gi, gr)).toBe('693901');
    expect(toHex(await commit(gi))).toBe('320e65a0432b88f32b0c3fa9e0125fd6deb2a86b383b9426badcb5c74e299df8');
  });
  it('an honest relay: one code on both screens, and only the new device gets the key', async () => {
    const key = seededBytes(5)(32);
    const c = await startCeremony('honest');
    expect(c.run.codesMatch).toBe(true);
    expect(c.run.nPubSeenByOld).toBe(c.run.nPubTrue);
    expect(c.state()).toBe('compare');
    const done = await c.decide('codes-match', key);
    expect(done).toMatchObject({ status: 'sent', state: 'sent', comparison: 'authenticated' });
    expect(done.run.sent).toMatchObject({ newDeviceGot: true, serverGot: false });
  });
  it('a relay that swaps keys: the codes differ; confirming anyway is an override that gives the relay the key while the new device still gets it too', async () => {
    const key = seededBytes(6)(32);
    const c = await startCeremony('swap');
    expect(c.run.commitmentOk).toBe(true); // the relay committed to its own key
    expect(c.run.nPubSeenByOld).not.toBe(c.run.nPubTrue);
    expect(c.run.codeOld).not.toBe(c.run.codeNew);
    expect(c.run.codesMatch).toBe(false);
    const done = await c.decide('codes-match', key);
    expect(done).toMatchObject({ status: 'sent', comparison: 'override' });
    expect(done.run.sent).toMatchObject({ newDeviceGot: true, serverGot: true });
  });
  it('FAIL-CLOSED: commitment mismatch — a relay that opens a key other than the one it committed to is refused by the new device, which shows no code, and nothing can be sent', async () => {
    const c = await startCeremony('reopen');
    // Independently: SHA-256 of the opened key (node:crypto) is not the commitment the new device received.
    expect(createHash('sha256').update(fromHex(c.run.ePubSeenByNew)).digest('hex')).not.toBe(c.run.commitmentSeen);
    expect(c.run.commitmentOk).toBe(false);
    expect(c.run.codeNew).toBeNull();
    expect(c.run.codesMatch).toBe(false);
    expect(c.state()).toBe('aborted');
    for (const d of ['codes-match', 'codes-differ'] as const) {
      const o = await c.decide(d, seededBytes(7)(32));
      expect(o).toMatchObject({ status: 'refused', reason: CEREMONY_REFUSAL.commitment, state: 'aborted', comparison: null });
      expect(o.run.sent).toBeUndefined();
    }
  });
  it('FAIL-CLOSED: refusal without confirmation — only an explicit "codes-match" sends the key; anything else sends nothing', async () => {
    const key = seededBytes(8)(32);
    const c = await startCeremony('honest');
    for (const d of [undefined, '', 'yes', true, 'CODES-MATCH'] as unknown as Decision[]) {
      const o = await c.decide(d, key);
      expect(o).toMatchObject({ status: 'refused', reason: CEREMONY_REFUSAL.noConfirmation, state: 'compare' });
      expect(o.run.sent).toBeUndefined();
    }
    const stopped = await c.decide('codes-differ', key);
    expect(stopped).toMatchObject({ status: 'stopped', state: 'stopped' });
    expect(stopped.run.sent).toBeUndefined();
  });
  it('FAIL-CLOSED: session retirement — a decided session refuses every later decision, two racing decisions send once, and a new session draws a fresh ephemeral key', async () => {
    const key = seededBytes(9)(32);
    const a = await startCeremony('honest');
    const [first, second] = await Promise.all([a.decide('codes-match', key), a.decide('codes-match', key)]);
    expect([first.status, second.status]).toEqual(['sent', 'refused']);
    expect(second.reason).toBe(CEREMONY_REFUSAL.retired);
    expect(a.state()).toBe('sent');
    expect(await a.decide('codes-match', key)).toMatchObject({ status: 'refused', reason: CEREMONY_REFUSAL.retired });
    const b = await startCeremony('honest');
    expect(await b.decide('codes-differ', key)).toMatchObject({ status: 'stopped' });
    const again = await b.decide('codes-match', key);
    expect(again).toMatchObject({ status: 'refused', reason: CEREMONY_REFUSAL.retired, state: 'stopped' });
    expect(again.run.sent).toBeUndefined();
    expect(b.run.ePubTrue).not.toBe(a.run.ePubTrue);
  });
});

describe('Trustee policy (review V2)', () => {
  // Independent expectations: the policy is "k distinct, well-formed shares from trustees 1..n";
  // the counts below are read from the vault's options, not from the implementation.
  const k3 = { ...options, escrow: false };
  const flip = (y: Uint8Array): Bytes => Uint8Array.from(y, (b, i) => (i === 0 ? b ^ 0x01 : b)) as Bytes;
  it('FAIL-CLOSED: k − 1 distinct shares are refused before interpolation; k distinct shares open the vault', async () => {
    const v = await createVault(k3, seededBytes(31));
    for (const pick of [[0, 1], [4, 2], [3]]) {
      const r = await recoverWithTrustees(v.record, pick.map((i) => v.shares[i]));
      expect(r).toMatchObject({ refusal: 'below-threshold', key: null, note: null });
      expect(r.reason).toContain(`the policy needs ${k3.k}`);
    }
    const ok = await recoverWithTrustees(v.record, [v.shares[3], v.shares[0], v.shares[4]]);
    expect(ok.refusal).toBeUndefined();
    expect(toHex(ok.key!)).toBe(toHex(v.vaultKey));
    expect(ok.note).toBe(k3.note);
  }, 60_000);
  it('FAIL-CLOSED: a duplicated trustee is refused even when the count of answers reaches k', async () => {
    const v = await createVault(k3, seededBytes(32));
    const r = await recoverWithTrustees(v.record, [v.shares[0], v.shares[0], v.shares[1]]);
    expect(r).toMatchObject({ refusal: 'duplicate', key: null });
    // The same trustee with a different value is a duplicate too, not a second trustee.
    expect((await recoverWithTrustees(v.record, [v.shares[0], { x: 1, y: v.shares[1].y }, v.shares[2]])).refusal).toBe('duplicate');
  }, 60_000);
  it('FAIL-CLOSED: malformed shares — x = 0, x beyond n, a fractional x and a short share — are refused by name', async () => {
    const v = await createVault(k3, seededBytes(33));
    const [a, b] = v.shares;
    const cases: Share[] = [{ x: 0, y: a.y }, { x: k3.n + 1, y: a.y }, { x: 1.5, y: a.y }, { x: 3, y: a.y.slice(0, 31) as Bytes }];
    for (const bad of cases) {
      const r = await recoverWithTrustees(v.record, [bad, a.x === bad.x ? v.shares[3] : a, b]);
      expect(r.refusal, JSON.stringify(bad.x)).toBe('malformed');
      expect(r.key).toBeNull();
    }
  }, 60_000);
  it('FAIL-CLOSED: inconsistent shares — beyond k, a damaged share is caught before GCM; at exactly k only the GCM tag catches it', async () => {
    const v = await createVault(k3, seededBytes(34));
    const s = v.shares;
    for (const four of [[s[0], s[1], s[2], { x: s[3].x, y: flip(s[3].y) }], [{ x: s[0].x, y: flip(s[0].y) }, s[1], s[2], s[3]]]) {
      const r = await recoverWithTrustees(v.record, four);
      expect(r).toMatchObject({ refusal: 'inconsistent', key: null });
    }
    // Exactly k, one damaged: the policy passes, interpolation gives a wrong key, and GCM refuses it.
    const three = await recoverWithTrustees(v.record, [{ x: s[0].x, y: flip(s[0].y) }, s[1], s[2]]);
    expect(three.refusal).toBeUndefined();
    expect(three.key).not.toBeNull();
    expect(toHex(three.key!)).not.toBe(toHex(v.vaultKey));
    expect(three.note).toBeNull();
    expect(three.reason).toContain('GCM tag fails');
    // All five honest shares are consistent and open the vault.
    expect((await recoverWithTrustees(v.record, [...s])).note).toBe(k3.note);
  }, 60_000);
});

describe('The breach', () => {
  it('the dictionary attack finds a listed password at its rank, and runs out on a random one', async () => {
    const v = await createVault({ ...options, escrow: false }, seededBytes(17));
    const r = await dictionaryAttack(v.record, GUESS_LIST);
    expect(r.found).toBe('sunshine2024');
    expect(r.guesses).toBe(GUESS_LIST.indexOf('sunshine2024') + 1);
    expect(r.guesses).toBe(5 * 16 + 6);
    expect(toHex(r.key!)).toBe(toHex(v.vaultKey));
    const strong = await createVault({ ...options, password: 'qR7-vX2_Lm9pT4wZ', escrow: false }, seededBytes(18));
    const miss = await dictionaryAttack(strong.record, GUESS_LIST);
    expect(miss).toMatchObject({ found: null, guesses: 256, finished: true });
  }, 60_000);
  it('a PIN guard: ten wrong PINs destroy the record; the stolen record falls to a search of at most 10,000 PINs', async () => {
    const secret = seededBytes(19)(32);
    const rec = await pinRecord('4071', secret, seededBytes(20));
    const guard = new PinGuard(rec);
    for (let i = 0; i < 9; i++) expect((await guard.attempt(String(i).padStart(4, '0'))).ok).toBe(false);
    expect(guard.left).toBe(1);
    expect((await guard.attempt('9999')).message).toContain('destroyed');
    expect((await guard.attempt('4071')).ok).toBe(false);
    expect(guard.isDestroyed).toBe(true);
    const found = await searchPins(rec);
    expect(found.pin).toBe('4071');
    expect(found.tried).toBe(4072);
    expect(toHex(found.secret!)).toBe(toHex(secret));
    const reset = new PinGuard(await pinRecord('0005', secret, seededBytes(21)));
    expect((await reset.attempt('0004')).ok).toBe(false);
    expect((await reset.attempt('0005')).ok).toBe(true);
    expect(reset.left).toBe(10);
  }, 120_000);
});
