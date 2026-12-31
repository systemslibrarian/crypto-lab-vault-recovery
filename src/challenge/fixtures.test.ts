/**
 * Shared browser/Python fixtures: records the page built (PBKDF2 in WebCrypto) and games the page
 * played, with every oracle call the worked program and the control made, their answers and the
 * outcome. The Python kit replays the calls through its own programs and must give the same
 * answers; its hashlib PBKDF2 must derive the same keys; its guess list must be the page's.
 * Regenerate with WRITE_FIXTURES=1 npx vitest run src/challenge/fixtures.test.ts.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { EXERCISES, GAME_BYTES, createVaultGame, secretsOf, type ExerciseId } from './vault-game';
import { control, worked } from './strategies';
import { GUESS_LIST } from '../vault/guesslist';
import { pbkdf2 } from '../vault/kdf';
import { toHex, utf8 } from '../vault/bytes';

const FILE = resolve('python/fixtures/cases.json');
type Call = { method: string; argument: unknown; result: unknown };
const wire = (v: unknown): unknown =>
  v instanceof Uint8Array ? { hex: toHex(v) } : Array.isArray(v) ? v.map(wire) : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, wire(x)])) : v;

async function record(id: ExerciseId, strategy: typeof worked, bytes: Uint8Array) {
  const game = await createVaultGame(id, { randomBytes: () => bytes });
  const calls: Call[] = [];
  const o = game.oracles as unknown as Record<string, (a?: unknown) => Promise<unknown>>;
  const spy = (method: string) => async (argument?: unknown) => {
    const result = await o[method](argument ?? []);
    calls.push({ method, argument: wire(argument ?? null), result: wire(method === 'breach' ? { ...(result as object), guessList: '(the guess list)' } : result) });
    return result;
  };
  const answer = await strategy({ breach: spy('breach'), guess: spy('guess'), open_escrow: spy('open_escrow') } as never);
  return { calls, answer: toHex(answer), won: (await game.finish(answer as never)).won };
}

describe('shared browser/Python fixtures', () => {
  it('cases.json: WebCrypto PBKDF2 keys, the guess list, and the calls, answers and outcomes of real games', async () => {
    const kdf = [];
    for (const [password, iterations] of [['sunshine2024', 1_000], ['monkey', 100_000], ['qR7-vX2_Lm9pT4wZ', 1]] as const) {
      const salt = utf8(`salt for ${password}`).slice(0, 16);
      kdf.push({ password, salt: toHex(salt), iterations, kek: toHex(await pbkdf2(utf8(password), salt, iterations)) });
    }
    if (process.env.WRITE_FIXTURES) {
      const games = [];
      for (const id of Object.keys(EXERCISES) as ExerciseId[]) {
        for (const s of [1, 2]) {
          // The first byte is the password's rank for listed passwords: one inside the slow-kdf budget, one outside.
          const bytes = Uint8Array.from({ length: GAME_BYTES }, (_, i) => (i === 0 ? (s === 1 ? 3 : 200) : (s * 101 + i * 29 + id.length * 7) & 255));
          const sec = secretsOf(id, bytes);
          games.push({
            exercise: id, bytes: toHex(bytes), password: sec.password, vaultKey: toHex(sec.vaultKey),
            kek: toHex(await pbkdf2(utf8(sec.password), sec.salt, EXERCISES[id].iterations)),
            worked: await record(id, worked, bytes), control: await record(id, control, bytes),
          });
        }
      }
      writeFileSync(FILE, `${JSON.stringify({ kdf, guessList: GUESS_LIST, games }, null, 1)}\n`);
    }
    const data = JSON.parse(readFileSync(FILE, 'utf8')) as { kdf: typeof kdf; guessList: string[]; games: { exercise: ExerciseId; bytes: string; password: string; vaultKey: string; worked: { calls: Call[]; answer: string; won: boolean }; control: { won: boolean } }[] };
    expect(data.kdf).toEqual(kdf);
    expect(data.guessList).toEqual(GUESS_LIST);
    expect(data.games).toHaveLength(8);
    for (const g of data.games) {
      expect(g.worked.won).toBe(g.worked.answer === g.vaultKey);
      expect(g.control.won).toBe(false);
    }
    // fast-kdf wins both; slow-kdf wins rank 3 (inside its 10 guesses) and loses rank 200; random-password never; escrow always.
    expect(data.games.map((g) => g.worked.won)).toEqual([true, true, true, false, false, false, true, true]);
  }, 120_000);
});
