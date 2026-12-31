import { open, seal } from '../vault/aead';
import { toHex, utf8, webRandom } from '../vault/bytes';
import { derivePasswordKek, kdfLabel, type PasswordKdf } from '../vault/kdf';
import { runKats } from '../vault/kat';
import { duration, int, ms } from './fmt';
import { h, note, panelIntro, rawData, threatModel, verdict } from './dom';

export const TIMED: readonly PasswordKdf[] = [
  { name: 'PBKDF2-HMAC-SHA256', iterations: 1_000 },
  { name: 'PBKDF2-HMAC-SHA256', iterations: 100_000 },
  { name: 'PBKDF2-HMAC-SHA256', iterations: 600_000 },
  { name: 'Argon2id', t: 2, m: 19 * 1024, p: 1 },
];
const RUNS = 3;

export function renderKdfPanel(root: HTMLElement): void {
  const katOut = h('div', { id: 'kd-kat', 'aria-live': 'polite' });
  const timeBtn = h('button', { type: 'button', class: 'btn btn-primary', id: 'kd-time' }, 'Time one guess under each setting');
  const timeOut = h('div', { id: 'kd-out', 'aria-live': 'polite' });
  const wrongBtn = h('button', { type: 'button', class: 'btn btn-ghost', id: 'kd-wrong' }, 'Try a password one character off');
  const wrongOut = h('div', { id: 'kd-wrong-out', 'aria-live': 'polite' });

  async function kats(): Promise<void> {
    katOut.setAttribute('aria-busy', 'true');
    const rows = await runKats();
    katOut.removeAttribute('aria-busy');
    const all = rows.every((r) => r.ok);
    katOut.replaceChildren(
      h('div', { class: 'table-wrap', role: 'region', 'aria-label': 'Known-answer tests', tabindex: '0' },
        h('table', { class: 'kat-table' },
          h('caption', { class: 'sr-caption' }, 'Each primitive this lab uses, run on a published test vector'),
          h('thead', {}, h('tr', {}, ...['Primitive and input', 'Source', 'Result'].map((c) => h('th', { scope: 'col' }, c)))),
          h('tbody', {}, ...rows.map((r) => h('tr', { 'data-kat': r.id, 'data-ok': String(r.ok) }, h('td', {}, r.name), h('td', {}, r.source), h('td', {}, r.ok ? '✓ matches' : '✕ differs')))),
        ),
      ),
      all ? verdict('pass', `ALL ${rows.length} KNOWN-ANSWER TESTS MATCH THEIR PUBLISHED VALUES ON THIS DEVICE.`) : verdict('fail', 'A KNOWN-ANSWER TEST FAILED.'),
      rawData('kd-kat-raw', 'Each known-answer test: expected and computed', rows),
    );
    katOut.querySelector('.verdict')?.setAttribute('data-verdict', all ? 'kats-pass' : 'kat-failed');
  }

  async function time(): Promise<void> {
    timeBtn.setAttribute('disabled', '');
    timeOut.setAttribute('aria-busy', 'true');
    const salt = webRandom(16);
    const rows: { kdf: PasswordKdf; msPerGuess: number; memoryMiB: number }[] = [];
    for (const kdf of TIMED) {
      await derivePasswordKek(kdf, utf8('warm-up'), salt); // not timed: the first call pays for setup
      const start = performance.now();
      for (let i = 0; i < RUNS; i++) await derivePasswordKek(kdf, utf8(`guess ${i}`), salt);
      rows.push({ kdf, msPerGuess: (performance.now() - start) / RUNS, memoryMiB: kdf.name === 'Argon2id' ? kdf.m / 1024 : 0 });
    }
    timeOut.removeAttribute('aria-busy');
    timeBtn.removeAttribute('disabled');
    timeOut.replaceChildren(
      h('div', { class: 'table-wrap', role: 'region', 'aria-label': 'Time per password guess on this device', tabindex: '0' },
        h('table', { class: 'compare-table', id: 'kd-table' },
          h('caption', { class: 'sr-caption' }, 'Measured time per guess and what it means for an attacker with this device'),
          h('thead', {}, h('tr', {}, ...['Setting', 'One guess here', 'Guesses per second (one core)', 'Memory per guess', 'A 1,000,000-word list'].map((c) => h('th', { scope: 'col' }, c)))),
          h('tbody', {}, ...rows.map((r, i) => h('tr', { 'data-row': String(i), 'data-ms': r.msPerGuess.toFixed(3) },
            h('th', { scope: 'row' }, kdfLabel(r.kdf)),
            h('td', { class: 'num' }, ms(r.msPerGuess)),
            h('td', { class: 'num' }, int(Math.round(1000 / r.msPerGuess))),
            h('td', { class: 'num' }, r.memoryMiB ? `${r.memoryMiB} MiB` : 'a few hundred bytes'),
            h('td', { class: 'num' }, duration((1e6 * r.msPerGuess) / 1000)),
          ))),
        ),
      ),
      h('p', { class: 'help' }, `Each figure is the mean of ${RUNS} derivations after one untimed warm-up, measured just now in this tab. An attacker runs many cores and GPUs at once, so divide by their number; Argon2id’s memory is what makes cheap parallel hardware expensive.`),
      verdict('pass', 'MEASURED — every guess against a stolen password wrap costs one run of its KDF.'),
      rawData('kd-raw', 'The timings as data', rows.map((r) => ({ kdf: r.kdf, msPerGuess: r.msPerGuess }))),
    );
    timeOut.querySelector('.verdict')?.setAttribute('data-verdict', 'timed');
  }

  async function wrong(): Promise<void> {
    const kdf: PasswordKdf = { name: 'PBKDF2-HMAC-SHA256', iterations: 1_000 };
    const salt = webRandom(16);
    const vaultKey = webRandom(32);
    const right = await derivePasswordKek(kdf, utf8('sunshine2024'), salt);
    const wrap = await seal(right, vaultKey, 'password');
    const off = await derivePasswordKek(kdf, utf8('sunshine2025'), salt);
    const opened = await open(off, wrap, 'password');
    const again = await open(right, wrap, 'password');
    const ok = opened === null && again !== null;
    wrongOut.replaceChildren(
      h('div', { class: 'both-sides' },
        h('p', {}, 'KEK from “sunshine2024”: ', h('code', {}, toHex(right))),
        h('p', {}, 'KEK from “sunshine2025”: ', h('code', {}, toHex(off))),
      ),
      ok
        ? verdict('pass', 'REFUSED — one character changes the whole key, and the wrap’s GCM tag rejects it. The right password still opens it.')
        : verdict('fail', 'THE WRONG PASSWORD WAS NOT REFUSED.'),
    );
    wrongOut.querySelector('.verdict')?.setAttribute('data-verdict', ok ? 'wrong-refused' : 'wrong-accepted');
  }

  timeBtn.addEventListener('click', () => void time());
  wrongBtn.addEventListener('click', () => void wrong());
  root.replaceChildren(
    panelIntro(
      'What a password guess costs',
      'A password is short and guessable, so it is never used as the key directly. A key-derivation function (KDF) turns it into a 256-bit key-encryption key, deliberately slowly: PBKDF2 repeats HMAC-SHA-256 thousands of times (RFC 8018); Argon2id also fills megabytes of memory per guess (RFC 9106).',
      'The slowness costs you once per unlock and costs a thief once per guess. First, the page checks that each primitive gives its published answer; then it times one guess under four settings on this device.',
    ),
    h('h3', {}, 'Known-answer tests'),
    katOut,
    h('h3', {}, 'One guess, timed'),
    h('div', { class: 'action-row' }, timeBtn),
    timeOut,
    h('h3', {}, 'How the guesser knows it is right'),
    h('p', {}, 'The wrap itself is the test: a wrong key fails AES-GCM’s 128-bit tag, the right one opens it. That is why a stolen wrap supports offline guessing — no server is asked.'),
    h('div', { class: 'action-row' }, wrongBtn),
    wrongOut,
    note('caveat', 'Timings depend on this device and browser. Argon2id runs in JavaScript here (@noble/hashes); native code is faster, for you and for the thief alike.'),
    threatModel({
      attacker: 'Someone holding a password wrap and its salt.',
      access: 'Unlimited offline computation; no contact with the server.',
      trusted: 'The KDF implementations, checked against their published vectors above.',
      success: 'A guess whose derived key opens the wrap.',
      notShown: 'GPU or ASIC speeds — only this browser’s, measured. A KDF multiplies the cost of each guess; it cannot help a password that is first on the list.',
    }),
  );
  void kats();
}
