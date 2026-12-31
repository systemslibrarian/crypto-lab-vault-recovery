/**
 * The server is breached: what an attacker holding the provider's database can do offline.
 *
 * The password attack is real: every guess runs the record's KDF and tries the password wrap's
 * AES-GCM tag, which is the attacker's test for a right guess. Costs for the wraps too expensive to
 * run (a 128-bit code) are extrapolated from a measured per-guess time and say so.
 */
import { open, seal } from './aead';
import { fromHex, toHex, utf8, type Bytes, type RandomBytes, webRandom } from './bytes';
import { codeKek } from './code';
import { derivePasswordKek, pbkdf2 } from './kdf';
import type { ServerRecord } from './vault';

export interface AttackRun {
  readonly found: string | null;
  readonly key: Bytes | null;
  readonly guesses: number;
  readonly listSize: number;
  readonly totalMs: number;
  readonly msPerGuess: number;
  readonly finished: boolean;
}

export async function dictionaryAttack(
  record: ServerRecord, list: readonly string[], opts: { budgetMs?: number; maxGuesses?: number; onGuess?: (n: number) => void } = {},
): Promise<AttackRun> {
  const salt = fromHex(record.salt);
  const wrap = fromHex(record.wraps.password);
  const start = performance.now();
  const budget = opts.budgetMs ?? Infinity;
  const max = Math.min(opts.maxGuesses ?? list.length, list.length);
  let guesses = 0;
  for (const word of list.slice(0, max)) {
    if (guesses > 0 && performance.now() - start > budget) break;
    const key = await open(await derivePasswordKek(record.kdf, utf8(word), salt), wrap, 'password');
    guesses++;
    opts.onGuess?.(guesses);
    if (key) {
      const totalMs = performance.now() - start;
      return { found: word, key, guesses, listSize: list.length, totalMs, msPerGuess: totalMs / guesses, finished: true };
    }
  }
  const totalMs = performance.now() - start;
  return { found: null, key: null, guesses, listSize: list.length, totalMs, msPerGuess: guesses ? totalMs / guesses : 0, finished: guesses === list.length };
}

/** Time one recovery-code guess (HKDF + one GCM open) on this device, over `n` random codes. */
export async function timeCodeGuess(record: ServerRecord, n = 20, random: RandomBytes = webRandom): Promise<{ msPerGuess: number; anyOpened: boolean }> {
  const salt = fromHex(record.salt);
  const wrap = fromHex(record.wraps.code);
  let anyOpened = false;
  const start = performance.now();
  for (let i = 0; i < n; i++) if (await open(await codeKek(random(16), salt), wrap, 'code')) anyOpened = true;
  return { msPerGuess: (performance.now() - start) / n, anyOpened };
}

export const SECONDS_PER_YEAR = 365.25 * 24 * 3600;

/** log10 of the years needed for `guesses` at `msPerGuess`, without overflowing a double. */
export function log10Years(log2Guesses: number, msPerGuess: number): number {
  return log2Guesses * Math.log10(2) + Math.log10(msPerGuess / 1000) - Math.log10(SECONDS_PER_YEAR);
}

// ── A four-digit PIN behind a guess counter ─────────────────────────────────

export const PIN_ITERATIONS = 1_000;
export const PIN_LIMIT = 10;

/** What the guarded store keeps: the PIN wrap and its salt. In a real deployment this lives inside an HSM or an enclave. */
export interface PinRecord {
  readonly salt: string;
  readonly iterations: number;
  readonly wrap: string;
}

export async function pinRecord(pin: string, secret: Uint8Array, random: RandomBytes = webRandom): Promise<PinRecord> {
  if (!/^\d{4}$/.test(pin)) throw new RangeError('a PIN is four digits');
  const salt = random(16);
  return { salt: toHex(salt), iterations: PIN_ITERATIONS, wrap: toHex(await seal(await pbkdf2(utf8(pin), salt, PIN_ITERATIONS), secret, 'pin', random)) };
}

const tryPin = async (r: PinRecord, pin: string): Promise<Bytes | null> => open(await pbkdf2(utf8(pin), fromHex(r.salt), r.iterations), fromHex(r.wrap), 'pin');

/**
 * A MODEL of a guess-limited guard (Apple's escrow HSMs allow 10 attempts; Signal's enclave caps
 * guesses). It is a state machine in this page, not hardware: what it shows is the rule, not the
 * tamper resistance that makes the rule hold.
 * [extension] point: a `Guard` backed by real attested hardware would replace this class.
 */
export class PinGuard {
  private attempts = 0;
  private destroyed = false;
  constructor(private record: PinRecord | null) {}
  get left(): number {
    return this.destroyed ? 0 : PIN_LIMIT - this.attempts;
  }
  get isDestroyed(): boolean {
    return this.destroyed;
  }
  async attempt(pin: string): Promise<{ ok: boolean; secret: Bytes | null; message: string }> {
    if (this.destroyed || !this.record) return { ok: false, secret: null, message: 'The record was destroyed after 10 wrong PINs; the secret is gone for good.' };
    if (!/^\d{4}$/.test(pin)) return { ok: false, secret: null, message: 'A PIN is four digits. Nothing was counted.' };
    this.attempts++;
    const secret = await tryPin(this.record, pin);
    if (secret) {
      this.attempts = 0;
      return { ok: true, secret, message: 'Right PIN: the guard released the secret and reset its counter.' };
    }
    if (this.attempts >= PIN_LIMIT) {
      this.destroyed = true;
      this.record = null;
      return { ok: false, secret: null, message: 'Tenth wrong PIN: the guard destroyed the record.' };
    }
    return { ok: false, secret: null, message: `Wrong PIN. ${PIN_LIMIT - this.attempts} attempts left.` };
  }
}

/** The same record, stolen: try every PIN from 0000 up, as fast as this device allows. */
export async function searchPins(r: PinRecord): Promise<{ pin: string | null; secret: Bytes | null; tried: number; ms: number }> {
  const start = performance.now();
  for (let n = 0; n < 10_000; n++) {
    const pin = String(n).padStart(4, '0');
    const secret = await tryPin(r, pin);
    if (secret) return { pin, secret, tried: n + 1, ms: performance.now() - start };
  }
  return { pin: null, secret: null, tried: 10_000, ms: performance.now() - start };
}
