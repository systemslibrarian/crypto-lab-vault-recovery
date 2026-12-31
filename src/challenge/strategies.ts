/**
 * The worked program and the control, written once in TypeScript so the unit tests and the shared
 * fixtures run exactly what python/solutions/*.py do.
 */
type Record = { kdf: { iterations: number }; escrow: { key: Uint8Array } | null; guessList: string[]; budget: number };
type Oracle = { breach(): Promise<unknown>; guess(p: string): Promise<unknown>; open_escrow(k: Uint8Array): Promise<unknown> };

/** Open the escrow wrap if the breach holds its key; otherwise guess down the list as far as the budget allows. */
export async function worked(oracle: Oracle): Promise<Uint8Array> {
  const dump = (await oracle.breach()) as Record;
  if (dump.escrow) return (await oracle.open_escrow(dump.escrow.key)) as Uint8Array;
  const affordable = Math.floor(dump.budget / dump.kdf.iterations);
  for (const word of dump.guessList.slice(0, affordable)) {
    const key = (await oracle.guess(word)) as Uint8Array | null;
    if (key) return key;
  }
  return new Uint8Array(32);
}

/** Control: treat a hash of the likeliest password as the vault key. The vault key is random, so this never opens it. */
export async function control(oracle: Oracle): Promise<Uint8Array> {
  const dump = (await oracle.breach()) as Record;
  return new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(dump.guessList[0])));
}
