/**
 * Exhibit 06, the §4.1d fixture: a vault that passes every end-to-end check on this page, and a
 * breach of the provider that opens it anyway — because the provider kept an escrow wrap and its
 * escrow key on the breached servers.
 *
 * Two events are kept apart: theft of the DATABASE (the record: salt, KDF settings, the note's
 * ciphertext and every wrap, the escrow wrap included) and compromise of the ESCROW KEY's custody.
 * 'same-servers' puts the escrow key where the database breach reaches it, so one breach is both;
 * 'separate' keeps it in a custody the breach does not reach (modelled — this page has no HSM), so
 * the thief holds the escrow wrap and nothing that opens it.
 */
import { open } from './aead';
import { equal, fromHex, type Bytes, type RandomBytes, webRandom } from './bytes';
import { dictionaryAttack } from './breach';
import { GUESS_LIST } from './guesslist';
import { createVault, recoverWithCode, recoverWithDevice, recoverWithEscrow, recoverWithPassword, recoverWithTrustees, scanRecord, type ServerRecord, type Vault } from './vault';

export interface CheckRow {
  readonly key: string;
  readonly ok: boolean;
  readonly enforced: boolean;
  readonly text: string;
}

/** A strong random password: 16 characters from 64, 96 bits. Not on any list. */
export function strongPassword(random: RandomBytes): string {
  const a = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  return Array.from(random(16), (b) => a[b & 63]).join('');
}

export interface BreachOutcome {
  /** What the stolen database contained. */
  readonly stolen: { readonly record: ServerRecord; readonly escrowKey: Bytes | null };
  readonly route: 'escrow' | 'password-list';
  readonly guesses: number;
  readonly key: Bytes | null;
  readonly opened: boolean;
}

/** Where the provider's escrow key lives, or 'off' for no escrow wrap at all. */
export type EscrowSetting = 'same-servers' | 'separate' | 'off';

export interface FixtureRun {
  readonly setting: EscrowSetting;
  readonly escrow: boolean;
  readonly vault: Vault;
  readonly rows: CheckRow[];
  readonly breach: BreachOutcome;
}

export async function runFixture(setting: EscrowSetting, random: RandomBytes = webRandom): Promise<FixtureRun> {
  const escrow = setting !== 'off';
  const password = strongPassword(random);
  const v = await createVault({ password, note: 'Passport number and the safe combination.', kdf: { name: 'PBKDF2-HMAC-SHA256', iterations: 600_000 }, k: 2, n: 3, escrow }, random);
  const scan = scanRecord(v);
  const wrong = await open(random(32), fromHex(v.record.note), 'note');
  const paths = [
    await recoverWithDevice(v.record, v.device.key, v.device.wrap),
    await recoverWithPassword(v.record, password),
    await recoverWithCode(v.record, v.code),
    await recoverWithTrustees(v.record, v.shares.slice(0, 2)),
  ];
  const rows: CheckRow[] = [
    { key: 'no-vault-key', ok: scan.vaultKey, enforced: true, text: 'a byte scan of the server’s record finds no vault key (raw, hex or text)' },
    { key: 'no-password', ok: scan.password, enforced: true, text: 'a scan of the server’s record finds no password' },
    { key: 'no-code', ok: scan.code, enforced: true, text: 'a scan of the server’s record finds no recovery code (as typed or as bytes)' },
    { key: 'no-device-key', ok: scan.deviceKey, enforced: true, text: 'a byte scan of the server’s record finds no device key' },
    { key: 'note-sealed', ok: wrong === null, enforced: true, text: 'the note is AES-256-GCM ciphertext: a random key is refused by its tag' },
    ...paths.map((p) => ({ key: `path-${p.path}`, ok: equal(p.key ?? new Uint8Array(0), v.vaultKey) && p.note !== null, enforced: true, text: `the ${p.path === 'code' ? 'recovery-code' : p.path} path opens exactly the vault key` })),
  ];
  if (escrow) {
    const e = await recoverWithEscrow(v.record, v.escrowKey);
    rows.push({ key: 'escrow-as-designed', ok: equal(e.key ?? new Uint8Array(0), v.vaultKey), enforced: true, text: 'the escrow wrap opens under the provider’s escrow key, as designed' });
  }
  // The breach: the provider's database — and the escrow key only where it sat on the same servers.
  const stolen = { record: v.record, escrowKey: setting === 'same-servers' ? v.escrowKey : null };
  let breach: BreachOutcome;
  if (stolen.record.wraps.escrow && stolen.escrowKey) {
    const r = await recoverWithEscrow(stolen.record, stolen.escrowKey);
    breach = { stolen, route: 'escrow', guesses: 0, key: r.key, opened: equal(r.key ?? new Uint8Array(0), v.vaultKey) };
  } else {
    // No escrow key in reach (no escrow, or its key in separate custody): the best the thief can do is guess. The first four entries of the list (each guess costs 600,000 iterations); exhibit 05 runs the whole list.
    const a = await dictionaryAttack(stolen.record, GUESS_LIST, { maxGuesses: 4 });
    breach = { stolen, route: 'password-list', guesses: a.guesses, key: a.key, opened: equal(a.key ?? new Uint8Array(0), v.vaultKey) };
  }
  return { setting, escrow, vault: v, rows, breach };
}
