/**
 * The vault: one random 256-bit vault key encrypts the note, and is wrapped once per recovery path.
 *
 *   note      AES-256-GCM(vault key, note)                         on the server
 *   device    AES-256-GCM(device key, vault key)                   on the device only
 *   password  AES-256-GCM(KDF(password, salt), vault key)          on the server
 *   code      AES-256-GCM(HKDF(code, salt), vault key)             on the server
 *   trustees  Shamir k-of-n shares of the vault key                one share on each trustee's device
 *   escrow    AES-256-GCM(provider escrow key, vault key)          on the server; the escrow key is the provider's
 *
 * Every wrap binds its path as associated data (src/vault/aead.ts).
 */
import { open, seal } from './aead';
import { concat, contains, fromHex, fromUtf8, toHex, utf8, type Bytes, type RandomBytes, webRandom, equal } from './bytes';
import { codeKek, encodeCode, parseCode } from './code';
import { derivePasswordKek, type PasswordKdf } from './kdf';
import { combine, interpolateAt, split, type Share } from './shamir';

export interface VaultOptions {
  readonly password: string;
  readonly note: string;
  readonly kdf: PasswordKdf;
  readonly k: number;
  readonly n: number;
  readonly escrow: boolean;
}

/** What the provider's database holds for this vault: everything a breach of it yields. */
export interface ServerRecord {
  readonly salt: string;
  readonly kdf: PasswordKdf;
  readonly note: string;
  readonly wraps: { readonly password: string; readonly code: string; readonly escrow?: string };
  readonly trustees: { readonly k: number; readonly n: number };
  readonly devices: readonly string[];
}

export interface Vault {
  readonly record: ServerRecord;
  readonly vaultKey: Bytes;
  /** The device's own key and its wrap: both stay on the device. */
  readonly device: { readonly name: string; readonly key: Bytes; readonly wrap: Bytes };
  readonly code: string;
  readonly shares: readonly Share[];
  /** The provider's escrow key, when escrow is on. Where it lives decides what a breach yields. */
  readonly escrowKey: Bytes | null;
  readonly options: VaultOptions;
}

/** The vault key's length, and so every trustee share's. */
export const KEY_BYTES = 32;

export const TRUSTEES = ['Ana', 'Bo', 'Chen', 'Dara', 'Eli', 'Fay', 'Gil'];

export async function createVault(options: VaultOptions, random: RandomBytes = webRandom, deviceName = 'Phone'): Promise<Vault> {
  if (options.password.length === 0) throw new RangeError('EMPTY_PASSWORD');
  const vaultKey = random(32);
  const salt = random(16);
  const deviceKey = random(32);
  const codeBytes = random(16);
  const escrowKey = options.escrow ? random(32) : null;
  const note = await seal(vaultKey, utf8(options.note), 'note', random);
  const password = await seal(await derivePasswordKek(options.kdf, utf8(options.password), salt), vaultKey, 'password', random);
  const code = await seal(await codeKek(codeBytes, salt), vaultKey, 'code', random);
  const escrow = escrowKey ? await seal(escrowKey, vaultKey, 'escrow', random) : undefined;
  const { shares } = split(vaultKey, options.k, options.n, random);
  return {
    record: {
      salt: toHex(salt), kdf: options.kdf, note: toHex(note),
      wraps: { password: toHex(password), code: toHex(code), ...(escrow ? { escrow: toHex(escrow) } : {}) },
      trustees: { k: options.k, n: options.n },
      devices: [deviceName],
    },
    vaultKey,
    device: { name: deviceName, key: deviceKey, wrap: await seal(deviceKey, vaultKey, 'device', random) },
    code: encodeCode(codeBytes),
    shares,
    escrowKey,
    options,
  };
}

export type Path = 'device' | 'password' | 'code' | 'trustees' | 'escrow';
export interface Recovery {
  readonly path: Path;
  readonly key: Bytes | null;
  readonly note: string | null;
  readonly reason: string;
}

/** The recovered key is only accepted if it opens the note: GCM is the check, not a flag. */
async function finish(path: Path, record: ServerRecord, key: Bytes | null, failure: string): Promise<Recovery> {
  if (!key) return { path, key: null, note: null, reason: failure };
  const plain = await open(key, fromHex(record.note), 'note');
  if (!plain) return { path, key, note: null, reason: 'The rebuilt key does not open the vault: the note’s GCM tag fails.' };
  return { path, key, note: fromUtf8(plain), reason: 'opened' };
}

export async function recoverWithDevice(record: ServerRecord, deviceKey: Uint8Array, wrap: Uint8Array): Promise<Recovery> {
  return finish('device', record, await open(deviceKey, wrap, 'device'), 'The device key does not open its wrap.');
}

export async function recoverWithPassword(record: ServerRecord, password: string): Promise<Recovery> {
  if (password.length === 0) return { path: 'password', key: null, note: null, reason: 'Type the vault password.' };
  const kek = await derivePasswordKek(record.kdf, utf8(password), fromHex(record.salt));
  return finish('password', record, await open(kek, fromHex(record.wraps.password), 'password'), 'Wrong password: the password wrap’s GCM tag fails.');
}

export async function recoverWithCode(record: ServerRecord, typed: string): Promise<Recovery> {
  const parsed = parseCode(typed);
  if (!parsed.ok) return { path: 'code', key: null, note: null, reason: parsed.reason };
  const kek = await codeKek(parsed.bytes, fromHex(record.salt));
  return finish('code', record, await open(kek, fromHex(record.wraps.code), 'code'), 'Wrong recovery code: the code wrap’s GCM tag fails.');
}

/** Why a trustee recovery was refused BEFORE any interpolation (policy and input checks). */
export type TrusteeRefusal = 'none-answered' | 'malformed' | 'duplicate' | 'below-threshold' | 'inconsistent';

export interface TrusteeRecovery extends Recovery {
  /** Set when the policy refused the shares before interpolating; the key is then null. */
  readonly refusal?: TrusteeRefusal;
}

/**
 * Trustee recovery under the vault's policy: k DISTINCT, well-formed shares from trustees 1..n.
 * Fewer than k are refused before any interpolation — interpolation would return a key for any
 * nonempty set, and showing what k − 1 shares do NOT determine is the math exhibit's job
 * (impliedMissingShares), not recovery's. More than k are checked for consistency: every extra
 * share must lie on the polynomial through the first k. Exactly k shares cannot be checked by
 * Shamir alone; the note's GCM tag is then the check.
 *
 * Shamir's scheme says nothing about WHO is asking or WHO answered: authenticating the requester to
 * each trustee, and each share to the requester, are separate mechanisms this page does not build.
 */
export async function recoverWithTrustees(record: ServerRecord, shares: readonly Share[]): Promise<TrusteeRecovery> {
  const { k, n } = record.trustees;
  const refuse = (refusal: TrusteeRefusal, reason: string): TrusteeRecovery => ({ path: 'trustees', key: null, note: null, reason, refusal });
  if (shares.length === 0) return refuse('none-answered', 'No trustee has answered.');
  for (const s of shares) {
    if (!Number.isInteger(s.x) || s.x < 1 || s.x > n) return refuse('malformed', `A share names trustee x = ${String(s.x)}; this vault’s trustees are x = 1 to ${n}.`);
    if (!(s.y instanceof Uint8Array) || s.y.length !== KEY_BYTES) return refuse('malformed', `Trustee ${s.x}’s share is ${s.y instanceof Uint8Array ? s.y.length : 'not'} bytes; a share of the vault key is ${KEY_BYTES}.`);
  }
  const xs = new Set(shares.map((s) => s.x));
  if (xs.size !== shares.length) return refuse('duplicate', 'The same trustee answered twice; a trustee counts once. Nothing was interpolated.');
  if (xs.size < k) return refuse('below-threshold', `${xs.size} distinct trustee${xs.size === 1 ? '' : 's'} answered; the policy needs ${k}. Nothing was interpolated.`);
  const basis = shares.slice(0, k);
  for (const extra of shares.slice(k)) {
    if (!equal(interpolateAt(basis, extra.x), extra.y)) {
      return refuse('inconsistent', `The ${shares.length} shares do not lie on one polynomial of degree ${k - 1}: trustee ${extra.x}’s share disagrees with the first ${k}. At least one share is wrong; nothing was accepted.`);
    }
  }
  return finish('trustees', record, combine(basis), '');
}

export async function recoverWithEscrow(record: ServerRecord, escrowKey: Uint8Array | null): Promise<Recovery> {
  if (!record.wraps.escrow) return { path: 'escrow', key: null, note: null, reason: 'This vault has no escrow wrap.' };
  if (!escrowKey) return { path: 'escrow', key: null, note: null, reason: 'The escrow key is not available.' };
  return finish('escrow', record, await open(escrowKey, fromHex(record.wraps.escrow), 'escrow'), 'The escrow key does not open the escrow wrap.');
}

/** The serialized record, as bytes, for scanning: does a secret appear in it in any form we print? */
export function recordBytes(record: ServerRecord): Bytes {
  const json = JSON.stringify(record);
  const hexes = json.match(/[0-9a-f]{32,}/g) ?? [];
  return concat(utf8(json), ...hexes.map((h) => fromHex(h.length % 2 ? h.slice(1) : h)));
}

export interface SecretScan {
  readonly vaultKey: boolean;
  readonly password: boolean;
  readonly code: boolean;
  readonly deviceKey: boolean;
}

function codeBytesOf(code: string): Bytes {
  const parsed = parseCode(code);
  if (!parsed.ok) throw new Error(parsed.reason);
  return parsed.bytes;
}

/** True where a secret is ABSENT from the record (as raw bytes, as hex, and as text). */
export function scanRecord(v: Vault): SecretScan {
  const hay = recordBytes(v.record);
  const absent = (secret: Uint8Array): boolean => !contains(hay, secret) && !contains(hay, utf8(toHex(secret)));
  return {
    vaultKey: absent(v.vaultKey),
    password: !contains(hay, utf8(v.options.password)),
    code: !contains(hay, utf8(v.code)) && absent(codeBytesOf(v.code)),
    deviceKey: absent(v.device.key),
  };
}

/**
 * Rotation after a device is lost: a fresh vault key re-encrypts the note and every path is
 * re-wrapped (a new recovery code, new trustee shares, a new device key for the new device). The
 * lost device's copy of the old vault key no longer opens anything stored after rotation.
 */
export async function rotate(v: Vault, newDeviceName: string, random: RandomBytes = webRandom): Promise<Vault> {
  const plain = await open(v.vaultKey, fromHex(v.record.note), 'note');
  if (!plain) throw new Error('the current vault key does not open the note');
  const next = await createVault({ ...v.options, note: fromUtf8(plain) }, random, newDeviceName);
  return next;
}

export const sameKey = (a: Uint8Array | null, b: Uint8Array): boolean => !!a && equal(a, b);
