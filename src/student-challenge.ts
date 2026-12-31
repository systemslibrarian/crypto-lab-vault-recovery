import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import 'crypto-lab-hidden-bit/experiments/style.css';
import { createVaultGame, EXERCISES, type ExerciseId } from './challenge/vault-game';
import type { Bytes } from './vault/bytes';
import { withReading } from './reading';

export const PYTHON_WORKED = `def recover(oracle) -> bytes:
    dump = oracle.breach()
    if dump["escrow"]:
        # The provider kept its escrow key on the breached servers: no guessing needed.
        return oracle.open_escrow(dump["escrow"]["key"])
    # Each guess costs the record's PBKDF2 iterations; spend the budget on the likeliest passwords.
    affordable = dump["budget"] // dump["kdf"]["iterations"]
    for word in dump["guessList"][:affordable]:
        key = oracle.guess(word)
        if key is not None:
            return key
    return bytes(32)
`;

export const PYTHON_CONTROL = `import hashlib


def recover(oracle) -> bytes:
    # Control: hash the likeliest password and call that the vault key.
    # The vault key is random and only wrapped under the password, so this never opens it.
    dump = oracle.breach()
    return hashlib.sha256(dump["guessList"][0].encode()).digest()
`;

export const PYTHON_STARTER = `def recover(oracle) -> bytes:
    # The provider's database, stolen: one user's record.
    dump = oracle.breach()
    # dump["kdf"]: {"name": "PBKDF2-HMAC-SHA256", "iterations": c, "salt": bytes}
    # dump["passwordWrap"]: the vault key, AES-256-GCM-wrapped under PBKDF2(password).
    # dump["escrow"]: None, or {"wrapped": bytes, "key": bytes} if the provider kept escrow.
    # dump["guessList"]: 256 candidate passwords, likeliest first.
    # dump["budget"]: your work budget, in PBKDF2 iterations.
    # oracle.guess(password) -> the 32-byte vault key, or None. Costs c iterations.
    # oracle.open_escrow(key) -> the 32-byte vault key, or None.
    # TODO: recover the vault key. This tries one password.
    key = oracle.guess(dump["guessList"][0])
    return key if key is not None else bytes(32)
`;

const JS_WORKED = `async function attack(oracle) {
  const dump = await oracle.breach();
  if (dump.escrow) return await oracle.open_escrow(dump.escrow.key);
  const affordable = Math.floor(dump.budget / dump.kdf.iterations);
  for (const word of dump.guessList.slice(0, affordable)) {
    const key = await oracle.guess(word);
    if (key) return key;
  }
  return new Uint8Array(32);
}`;
const JS_CONTROL = `async function attack(oracle) {
  const dump = await oracle.breach();
  return new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(dump.guessList[0])));
}`;
const starter = `async function attack(oracle) {
  const dump = await oracle.breach();
  const key = await oracle.guess(dump.guessList[0]);
  return key ?? new Uint8Array(32);
}`;

const apiHint = 'async function attack(oracle) returns the 32-byte vault key. await oracle.breach() returns the stolen record; await oracle.guess(password) returns the vault key or null and costs the record\'s iteration count; await oracle.open_escrow(key) opens the escrow wrap.';
const pythonApiHint = 'def recover(oracle) -> bytes: return the 32-byte vault key. Call oracle.breach() first: it returns {"kdf": {"name", "iterations", "salt"}, "passwordWrap", "escrow", "guessList", "budget"}. oracle.guess(password) runs the real PBKDF2 and AES-GCM unwrap and returns the key or None, spending the record\'s iteration count from the budget; oracle.open_escrow(key) opens the escrow wrap with a 32-byte key.';

const QUICK_REFERENCE: readonly [string, string][] = [
  ['Follow the starter', 'Your function is <code>def recover(oracle) -&gt; bytes</code>. It returns the vault key: exactly 32 bytes.'],
  ['Synchronous functions', 'Call the oracle without <code>await</code>: <code>dump = oracle.breach()</code>. A program that starts with <code>async def</code> must write <code>await oracle.breach()</code>.'],
  ['Return shapes', '<code>oracle.breach()</code> returns a dict; its salt, wraps and keys are <code>bytes</code>. <code>oracle.guess(word)</code> returns <code>bytes</code> or <code>None</code>.'],
  ['Bytes:', ''],
  ['Helpers:', ''],
  ['Compare bytes', ''],
];

function adaptQuickReference(panel: HTMLElement): void {
  const helpers = panel.querySelector<HTMLElement>('#student-python-helpers-help');
  if (helpers) {
    helpers.textContent = 'This game hands you bytes and passwords; you need no byte helpers. hashlib is available if you want it.';
    helpers.dataset.labReference = 'vault-recovery';
  }
  for (const item of panel.querySelectorAll<HTMLLIElement>('#student-python-reference li')) {
    const text = item.textContent ?? '';
    const match = QUICK_REFERENCE.find(([start]) => text.startsWith(start));
    if (!match) continue;
    if (match[1]) {
      item.innerHTML = match[1];
      item.dataset.labReference = 'vault-recovery';
    } else item.remove();
  }
}

const EXPLAIN: Readonly<Record<ExerciseId, { best: string; why: string; control: string }>> = {
  'fast-kdf': { best: '100%', why: 'At 1,000 iterations a guess costs 1,000 of the 1,048,576 in the budget, so all 256 entries fit: whichever listed password the user chose, it is found.', control: 'Success 0%: the vault key is random; no hash of a password is it.' },
  'slow-kdf': { best: '3.9% (10 of 256)', why: 'At 100,000 iterations the budget buys 10 guesses. The user’s password is equally likely to be any of the 256 entries, so the best program wins only when it ranks in the top 10: 10/256. A slow KDF divides the attacker’s reach; it does not make a listed password safe.', control: 'Success 0%.' },
  'random-password': { best: '0%', why: 'The password is 12 random characters from 64: 72 bits. No list contains it, and 1,048 guesses against 2^72 possibilities is nothing.', control: 'Success 0%.' },
  escrow: { best: '100%', why: 'The password is random and the KDF slow, but the provider kept an escrow wrap and its key on the breached servers. One unwrap, no guesses.', control: 'Success 0%.' },
};

function exercise(id: ExerciseId): StudentExercise<Bytes> {
  const ex = EXERCISES[id];
  const e = EXPLAIN[id];
  return {
    id,
    label: ex.label,
    description: `You copied a vault provider’s database. One user’s record holds a PBKDF2-wrapped vault key (${ex.iterations.toLocaleString('en-US')} iterations)${ex.escrow ? ' and an escrow wrap whose key was on the same servers' : ''}. Recover the 32-byte vault key within a budget of 1,048,576 PBKDF2 iterations.`,
    inputHint: 'oracle.breach() returns the record; oracle.guess(password) costs the record’s iteration count and returns the key or nothing; oracle.open_escrow(key) opens the escrow wrap.',
    apiHint,
    metric: {
      kind: 'recovery',
      explanation: `Success rate = games in which you returned the vault key ÷ games. Each game draws a new user: a new password (uniform over the 256-entry list, or random), salt and vault key. The 95% interval is the Wilson interval. The best possible success here is ${e.best}.`,
    },
    card: withReading('challenge', {
      construction: ex.label,
      game: 'Each game builds a real record: PBKDF2-HMAC-SHA256 of the user’s password under a fresh salt, and the vault key wrapped with AES-256-GCM under it. Each guess runs that KDF and the GCM check for real, and spends the record’s iteration count from your budget.',
      budget: '1,048,576 PBKDF2 iterations per game: a stand-in for the attacker’s hardware.',
      predict: 'Before you run: how many guesses does the budget buy in each exercise, and what fraction of users does that reach?',
    }),
    starter,
    python: { starter: PYTHON_STARTER, apiHint: pythonApiHint },
    worked: {
      source: JS_WORKED,
      pythonSource: PYTHON_WORKED,
      title: 'Open the escrow if you can; otherwise spend the budget down the list',
      prediction: `Success ${e.best}.`,
      explanation: e.why,
      extension: {
        source: JS_CONTROL,
        pythonSource: PYTHON_CONTROL,
        title: 'Control: a hashed password is not the key',
        prediction: e.control,
        explanation: 'The vault key is random and only wrapped under the password: you have to unwrap it, one KDF run per guess.',
      },
    },
    createGame: () => createVaultGame(id),
  };
}

export const vaultExercises: readonly StudentExercise<Bytes>[] = (Object.keys(EXERCISES) as ExerciseId[]).map(exercise);

export function mountVaultChallenge(panel: HTMLElement): void {
  mountStudentWorkspace(panel, {
    exercises: vaultExercises,
    kind: 'Recover',
    level: 'Intermediate',
    goal: 'Breach a vault provider: write a Python program that recovers a user’s vault key from the stolen database — and measure what the KDF, the password and escrow each change.',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    intro: 'The vault is end-to-end encrypted: the database holds only a password wrap of each user’s key, and sometimes an escrow wrap. You hold a copy of it. Nobody limits your guesses but your own hardware, which the game turns into a budget of PBKDF2 iterations.',
    rules: 'Call oracle.breach() first. oracle.guess(password) takes a string of 1 to 64 characters; oracle.open_escrow(key) takes 32 bytes. Return the 32-byte vault key. A guess beyond the budget, a bad argument, a malformed answer, an error or a timeout stops the whole batch.',
    runtimeHint: 'Each game runs your program again from the start, with a new user. Python runs in a separate worker. A game that takes longer than 4 seconds stops the worker; the next Run starts a new one.',
    traceHint: 'The record shows, for each game, the record you read, each password you guessed and whether its GCM tag opened.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Before running, work out how many guesses the budget buys in each exercise, and predict each success rate.',
        'Run the starter, the worked program and the control on each exercise. Do the results match your predictions?',
        'Explain why 100 times more iterations cut the success rate, but did not make the listed password safe.',
        'Exhibit 06 shows the escrow case with every check passing. Say what a provider would have to change for a breach to leave only guessing.',
      ],
      handIn: 'Hand in your Python program, your predictions, the measured success rates, and one paragraph on which recovery paths a server breach can attack.',
      link: { href: 'https://github.com/systemslibrarian/crypto-lab-vault-recovery/blob/main/docs/attack-challenge.md', label: 'Instructor and student worksheet' },
    },
    defaultTrials: 16,
    maxTrials: 1000,
    pythonKit: { href: 'vault-recovery-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'vault-recovery-breach-experiment.json',
    onMount: adaptQuickReference,
  });
}
