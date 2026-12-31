import { createHash, pbkdf2Sync } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  BREACH_MESSAGE, BUDGET, BUDGET_MESSAGE, CLOSED_MESSAGE, ESCROW_MESSAGE, EXERCISES, FIRST_MESSAGE, GAME_BYTES, GUESS_MESSAGE,
  NO_ESCROW_MESSAGE, RETURN_MESSAGE, createVaultGame, secretsOf, type ExerciseId,
} from './vault-game';
import { control, worked } from './strategies';

/** Game bytes with a chosen first byte (the password's rank when it is drawn from the list). */
const fixed = (seed: number, rank = seed) => ({
  randomBytes: (n: number) => Uint8Array.from({ length: n }, (_, i) => (i === 0 ? rank : (seed * 37 + i * 11) & 255)),
});
async function play(id: ExerciseId, strategy: typeof worked, seed: number, rank = seed): Promise<boolean> {
  const game = await createVaultGame(id, fixed(seed, rank));
  return (await game.finish(await strategy(game.oracles as never) as never)).won;
}

describe('The vault-recovery Challenge', () => {
  it('the worked program wins exactly as predicted: fast-kdf always, escrow always, random-password never', async () => {
    for (const rank of [0, 100, 255]) {
      expect(await play('fast-kdf', worked, 1, rank), `fast-kdf rank ${rank}`).toBe(true);
      expect(await play('escrow', worked, 2, rank)).toBe(true);
    }
    for (const seed of [1, 2]) expect(await play('random-password', worked, seed)).toBe(false);
  }, 60_000);

  it('slow-kdf: the budget buys 10 guesses of 100,000 iterations, so the worked program wins exactly when the password ranks in the top 10', async () => {
    expect(Math.floor(BUDGET / EXERCISES['slow-kdf'].iterations)).toBe(10);
    for (const rank of [0, 9]) expect(await play('slow-kdf', worked, 3, rank), `rank ${rank}`).toBe(true);
    for (const rank of [10, 200]) expect(await play('slow-kdf', worked, 3, rank), `rank ${rank}`).toBe(false);
  }, 60_000);

  it('the control — a hash of the likeliest password as the key — never wins', async () => {
    for (const id of Object.keys(EXERCISES) as ExerciseId[]) expect(await play(id, control, 4, 0), id).toBe(false);
  }, 60_000);

  it('the record: real PBKDF2 under the stated salt and count (re-derived with node:crypto), escrow only where the exercise keeps one', async () => {
    const game = await createVaultGame('fast-kdf', fixed(5, 7));
    const d = (await game.oracles.breach([])) as Record<string, any>;
    const s = secretsOf('fast-kdf', fixed(5, 7).randomBytes(GAME_BYTES));
    expect(s.password).toBe(d.guessList[7]);
    expect(d.kdf).toMatchObject({ name: 'PBKDF2-HMAC-SHA256', iterations: 1000 });
    expect(Buffer.from(d.kdf.salt).toString('hex')).toBe(Buffer.from(s.salt).toString('hex'));
    expect(d.passwordWrap).toHaveLength(12 + 32 + 16);
    expect(d.escrow).toBeNull();
    expect(d.budget).toBe(2 ** 20);
    expect(d.guessList).toHaveLength(256);
    // The guess oracle opens the wrap with exactly the KEK node:crypto derives.
    const kek = pbkdf2Sync(s.password, Buffer.from(s.salt), 1000, 32, 'sha256');
    const decipher = (await import('node:crypto')).createDecipheriv('aes-256-gcm', kek, Buffer.from(d.passwordWrap.slice(0, 12)));
    decipher.setAAD(Buffer.from('vault-recovery password-wrap v1'));
    decipher.setAuthTag(Buffer.from(d.passwordWrap.slice(-16)));
    const key = Buffer.concat([decipher.update(Buffer.from(d.passwordWrap.slice(12, -16))), decipher.final()]);
    expect(key.toString('hex')).toBe(Buffer.from(s.vaultKey).toString('hex'));
    expect(Buffer.from((await game.oracles.guess(s.password)) as Uint8Array).toString('hex')).toBe(key.toString('hex'));
    expect(await game.oracles.guess('not on the list')).toBeNull();
    const eg = await createVaultGame('escrow', fixed(5));
    const e = (await eg.oracles.breach(undefined)) as Record<string, any>;
    expect(e.escrow.key).toHaveLength(32);
    expect(await eg.oracles.open_escrow(new Uint8Array(32).fill(7))).toBeNull();
    expect(Buffer.from((await eg.oracles.open_escrow(e.escrow.key)) as Uint8Array).toString('hex')).toBe(Buffer.from(secretsOf('escrow', fixed(5).randomBytes(GAME_BYTES)).vaultKey).toString('hex'));
    const r = secretsOf('random-password', fixed(5).randomBytes(GAME_BYTES));
    expect(r.password).toMatch(/^[A-Za-z0-9_-]{12}$/);
    expect(r.rank).toBeNull();
    expect(createHash('sha256').update(r.password).digest()).toHaveLength(32);
  }, 60_000);

  it('fails closed: arguments, the work budget, escrow without a wrap, an answer first, a malformed answer, sticky failure', async () => {
    for (const bad of [5, '', 'x'.repeat(65), ['a'], null]) {
      const g = await createVaultGame('fast-kdf', fixed(1));
      await g.oracles.breach([]);
      await expect(g.oracles.guess(bad)).rejects.toThrow(GUESS_MESSAGE);
      await expect(g.oracles.guess('password')).rejects.toThrow(GUESS_MESSAGE);
    }
    const b = await createVaultGame('fast-kdf', fixed(1));
    await expect(b.oracles.breach([1])).rejects.toThrow(BREACH_MESSAGE);
    const slow = await createVaultGame('slow-kdf', fixed(1, 255));
    for (let i = 0; i < 10; i++) await slow.oracles.guess(`miss ${i}`);
    await expect(slow.oracles.guess('one more')).rejects.toThrow(BUDGET_MESSAGE);
    await expect(slow.finish(new Uint8Array(32))).rejects.toThrow(BUDGET_MESSAGE);
    const noEscrow = await createVaultGame('fast-kdf', fixed(1));
    await expect(noEscrow.oracles.open_escrow(new Uint8Array(32))).rejects.toThrow(NO_ESCROW_MESSAGE);
    for (const bad of [new Uint8Array(31), 'aa', null]) {
      const g = await createVaultGame('escrow', fixed(1));
      await expect(g.oracles.open_escrow(bad)).rejects.toThrow(ESCROW_MESSAGE);
    }
    const early = await createVaultGame('fast-kdf', fixed(1));
    await expect(early.finish(new Uint8Array(32))).rejects.toThrow(FIRST_MESSAGE);
    for (const bad of [new Uint8Array(31), new Uint8Array(33), 'ab'.repeat(32), [1, 2], null]) {
      const g = await createVaultGame('fast-kdf', fixed(1));
      await g.oracles.breach([]);
      await expect(g.finish(bad as never)).rejects.toThrow(RETURN_MESSAGE);
    }
    const done = await createVaultGame('fast-kdf', fixed(1));
    await done.oracles.breach([]);
    await done.finish(new Uint8Array(32));
    await expect(done.oracles.breach([])).rejects.toThrow(CLOSED_MESSAGE);
  }, 60_000);

  it('draws exactly 117 random bytes per game and refuses a bad random source', async () => {
    let calls = 0;
    await createVaultGame('fast-kdf', { randomBytes: (n) => { calls++; expect(n).toBe(GAME_BYTES); return new Uint8Array(n); } });
    expect(calls).toBe(1);
    expect(GAME_BYTES).toBe(117);
    await expect(createVaultGame('fast-kdf', { randomBytes: () => new Uint8Array(3) })).rejects.toThrow('invalid byte string');
  });
});
