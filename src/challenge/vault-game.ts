/**
 * The Challenge: you broke into the vault provider's database. Recover one user's vault key.
 *
 * oracle.breach() returns the stolen record: the KDF and salt, the password wrap, the escrow wrap
 * and escrow key when the provider kept one on the breached server, the attacker's 256-entry guess
 * list and the work budget. oracle.guess(password) runs the record's real PBKDF2-HMAC-SHA256 and
 * opens the password wrap with AES-256-GCM; it returns the vault key (32 bytes) or None, and costs
 * the record's iteration count from a budget of 2^20 iterations — the attacker's hardware, made a
 * number. oracle.open_escrow(key) opens the escrow wrap. Return the vault key's 32 bytes.
 *
 * Exact best success, from the rules (the password is uniform over the list where it is drawn from
 * it): fast-kdf 1 (256 guesses × 1,000 ≤ 2^20), slow-kdf 10/256 (only 10 guesses of 100,000 fit),
 * random-password 0 for a list search (a 72-bit random password; at most 1,048/2^72 for anyone),
 * escrow 1 (the escrow key was on the breached server).
 */
import type { StudentGame, StudentQuery, WireValue } from 'crypto-lab-hidden-bit/experiments';
import { open, seal } from '../vault/aead';
import { equal, toHex, utf8, type Bytes } from '../vault/bytes';
import { GUESS_LIST } from '../vault/guesslist';
import { pbkdf2 } from '../vault/kdf';

export const EXERCISES = {
  'fast-kdf': { iterations: 1_000, password: 'list', escrow: false, label: 'A listed password, PBKDF2 with 1,000 iterations' },
  'slow-kdf': { iterations: 100_000, password: 'list', escrow: false, label: 'A listed password, PBKDF2 with 100,000 iterations' },
  'random-password': { iterations: 1_000, password: 'random', escrow: false, label: 'A random 12-character password, 1,000 iterations' },
  escrow: { iterations: 100_000, password: 'random', escrow: true, label: 'A random password, and server-held escrow' },
} as const satisfies Record<string, { iterations: number; password: 'list' | 'random'; escrow: boolean; label: string }>;
export type ExerciseId = keyof typeof EXERCISES;

export const BUDGET = 2 ** 20;
export const KDF_NAME = 'PBKDF2-HMAC-SHA256';
export const PASSWORD_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
/** Random bytes per game, in order: rank 1, random password 12, salt 16, vault key 32, wrap nonce 12, escrow key 32, escrow nonce 12. */
export const GAME_BYTES = 1 + 12 + 16 + 32 + 12 + 32 + 12;

export const GUESS_MESSAGE = 'guess takes one password: a string of 1 to 64 characters.';
export const BUDGET_MESSAGE = `Work budget spent: another guess would pass ${BUDGET.toLocaleString('en-US')} PBKDF2 iterations.`;
export const ESCROW_MESSAGE = 'open_escrow takes one 32-byte key.';
export const NO_ESCROW_MESSAGE = 'This vault has no escrow wrap.';
export const BREACH_MESSAGE = 'breach takes no arguments.';
export const FIRST_MESSAGE = 'Read the stolen record first: call oracle.breach().';
export const RETURN_MESSAGE = 'Return the vault key: exactly 32 bytes.';
export const CLOSED_MESSAGE = 'This game is already closed.';

export interface GamePlatform {
  randomBytes(length: number): Uint8Array;
}
const webPlatform: GamePlatform = { randomBytes: (n) => crypto.getRandomValues(new Uint8Array(n)) };

export interface GameSecrets {
  readonly password: string;
  readonly rank: number | null;
  readonly salt: Bytes;
  readonly vaultKey: Bytes;
  readonly nonce: Bytes;
  readonly escrowKey: Bytes;
  readonly escrowNonce: Bytes;
}

/** Slice the game's random bytes into its secrets. */
export function secretsOf(id: ExerciseId, bytes: Uint8Array): GameSecrets {
  const at = (from: number, n: number): Bytes => bytes.slice(from, from + n) as Bytes;
  const rank = EXERCISES[id].password === 'list' ? bytes[0] : null;
  const password = rank !== null ? GUESS_LIST[rank] : Array.from(bytes.subarray(1, 13), (b) => PASSWORD_ALPHABET[b & 63]).join('');
  return { password, rank, salt: at(13, 16), vaultKey: at(29, 32), nonce: at(61, 12), escrowKey: at(73, 32), escrowNonce: at(105, 12) };
}

/** The stolen record, as the provider stored it. */
export async function buildRecord(id: ExerciseId, s: GameSecrets) {
  const ex = EXERCISES[id];
  const kek = await pbkdf2(utf8(s.password), s.salt, ex.iterations);
  const passwordWrap = await seal(kek, s.vaultKey, 'password', () => s.nonce);
  const escrowWrap = ex.escrow ? await seal(s.escrowKey, s.vaultKey, 'escrow', () => s.escrowNonce) : null;
  return {
    kdf: { name: KDF_NAME, iterations: ex.iterations, salt: s.salt },
    passwordWrap,
    escrow: escrowWrap ? { wrapped: escrowWrap, key: s.escrowKey } : null,
    guessList: [...GUESS_LIST],
    budget: BUDGET,
  };
}

const isKey = (v: unknown): v is Uint8Array => v instanceof Uint8Array && v.length === 32;

export async function createVaultGame(id: ExerciseId, platform: GamePlatform = webPlatform): Promise<StudentGame<Bytes>> {
  const ex = EXERCISES[id];
  if (!ex) throw new TypeError('Unknown construction.');
  const bytes = platform.randomBytes(GAME_BYTES);
  if (!(bytes instanceof Uint8Array) || bytes.length !== GAME_BYTES) throw new Error('Random source returned an invalid byte string.');
  const s = secretsOf(id, bytes);
  const record = await buildRecord(id, s);
  const transcript: StudentQuery[] = [];
  let spent = 0;
  let guesses = 0;
  let read = false;
  let closed = false;
  let failure: Error | undefined;
  const fail = (cause: unknown): never => {
    failure ??= cause instanceof Error ? cause : new Error('The oracle failed.');
    throw failure;
  };
  const checkOpen = (): void => {
    if (failure) throw failure;
    if (closed) throw new Error(CLOSED_MESSAGE);
  };
  const parseResult = (raw: unknown): Bytes => {
    checkOpen();
    if (!read) return fail(new Error(FIRST_MESSAGE));
    if (!isKey(raw)) return fail(new TypeError(RETURN_MESSAGE));
    return new Uint8Array(raw);
  };
  return {
    oracles: Object.freeze({
      breach: async (argument: unknown) => {
        checkOpen();
        if (!(argument === undefined || (Array.isArray(argument) && argument.length === 0))) return fail(new TypeError(BREACH_MESSAGE));
        read = true;
        transcript.push({ method: 'breach', input: '', output: `${KDF_NAME}, ${ex.iterations} iterations${ex.escrow ? ', escrow wrap and key' : ''}` });
        return {
          kdf: { name: KDF_NAME, iterations: ex.iterations, salt: new Uint8Array(s.salt) },
          passwordWrap: new Uint8Array(record.passwordWrap),
          escrow: record.escrow ? { wrapped: new Uint8Array(record.escrow.wrapped), key: new Uint8Array(record.escrow.key) } : null,
          guessList: [...GUESS_LIST],
          budget: BUDGET,
        } as unknown as WireValue;
      },
      guess: async (argument: unknown) => {
        checkOpen();
        try {
          if (typeof argument !== 'string' || argument.length < 1 || argument.length > 64) throw new TypeError(GUESS_MESSAGE);
          if (spent + ex.iterations > BUDGET) throw new RangeError(BUDGET_MESSAGE);
        } catch (error) {
          return fail(error);
        }
        spent += ex.iterations;
        guesses++;
        // The attacker's work: the record's KDF on the guess, then the wrap's GCM tag as the test.
        const key = await open(await pbkdf2(utf8(argument as string), s.salt, ex.iterations), record.passwordWrap, 'password');
        checkOpen();
        transcript.push({ method: 'guess', input: argument as string, output: key ? 'opened' : 'tag fails' });
        return key ? (new Uint8Array(key) as unknown as WireValue) : null;
      },
      open_escrow: async (argument: unknown) => {
        checkOpen();
        try {
          if (!isKey(argument)) throw new TypeError(ESCROW_MESSAGE);
          if (!record.escrow) throw new RangeError(NO_ESCROW_MESSAGE);
        } catch (error) {
          return fail(error);
        }
        const key = await open(argument as Uint8Array, record.escrow!.wrapped, 'escrow');
        checkOpen();
        transcript.push({ method: 'open_escrow', input: `${toHex(argument as Uint8Array).slice(0, 16)}…`, output: key ? 'opened' : 'tag fails' });
        return key ? (new Uint8Array(key) as unknown as WireValue) : null;
      },
    }),
    parseResult,
    finish: async (answer: Bytes) => {
      const a = parseResult(answer);
      closed = true;
      const won = equal(a, s.vaultKey);
      return {
        won,
        title: won ? 'Recovered: the vault key' : 'Not recovered',
        detail: won
          ? `You returned the vault key after ${guesses} guess${guesses === 1 ? '' : 'es'} (${spent.toLocaleString('en-US')} of ${BUDGET.toLocaleString('en-US')} iterations).`
          : `The key you returned does not open the vault. ${s.rank !== null ? `The password was entry ${s.rank + 1} of the guess list.` : 'The password was not on the guess list.'}`,
        queries: transcript.map((q) => ({ ...q })),
        record: { construction: id, guesses, iterationsSpent: spent, passwordRank: s.rank === null ? 'not on the list' : s.rank + 1 },
      };
    },
    dispose: () => {
      closed = true;
    },
  };
}
