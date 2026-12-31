import { fingerprint, toHex, webRandom } from '../vault/bytes';
import { dictionaryAttack, log10Years, PIN_LIMIT, PinGuard, pinRecord, searchPins, timeCodeGuess, type PinRecord } from '../vault/breach';
import { strongPassword } from '../vault/fixture';
import { GUESS_LIST } from '../vault/guesslist';
import { kdfLabel, type PasswordKdf } from '../vault/kdf';
import { createVault, sameKey } from '../vault/vault';
import { TIMED } from './kdfPanel';
import { duration, int, ms } from './fmt';
import { control, h, note, numberInput, panelIntro, rawData, select, selectWrap, threatModel, verdict } from './dom';

const PASSWORDS: [string, string][] = [
  ['monkey', '“monkey”'],
  ['sunshine2024', '“sunshine2024”'],
  ['superman#1', '“superman#1”'],
  ['random', 'a random 16-character password'],
];
export const ATTACK_BUDGET_MS = 15_000;

export function renderBreachPanel(root: HTMLElement): void {
  const pwSel = select('br-password', PASSWORDS, 'sunshine2024');
  const kdfSel = select('br-kdf', TIMED.map((k, i) => [String(i), kdfLabel(k)]), '0');
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'br-run' }, 'Steal the database and attack the password wrap');
  const progress = h('p', { class: 'help', id: 'br-progress', role: 'status', 'aria-live': 'polite' }, '');
  const out = h('div', { id: 'br-out', 'aria-live': 'polite' });

  async function attack(): Promise<void> {
    run.setAttribute('disabled', '');
    out.setAttribute('aria-busy', 'true');
    const kdf: PasswordKdf = TIMED[Number(kdfSel.value)];
    const password = pwSel.value === 'random' ? strongPassword(webRandom) : pwSel.value;
    const v = await createVault({ password, note: 'Tax returns 2019–2025.', kdf, k: 3, n: 5, escrow: false });
    const a = await dictionaryAttack(v.record, GUESS_LIST, { budgetMs: ATTACK_BUDGET_MS, onGuess: (n) => { if (n % 8 === 0) progress.textContent = `${n} of ${GUESS_LIST.length} guesses tried…`; } });
    const code = await timeCodeGuess(v.record);
    progress.textContent = '';
    out.removeAttribute('aria-busy');
    run.removeAttribute('disabled');
    const opened = sameKey(a.key, v.vaultKey);
    const fullList = (GUESS_LIST.length * a.msPerGuess) / 1000;
    const codeYears = log10Years(127, code.msPerGuess);
    out.replaceChildren(
      h('h3', {}, 'What the thief holds'),
      h('pre', { class: 'listing', tabindex: '0', role: 'region', 'aria-label': 'The stolen record', id: 'br-record' }, JSON.stringify(v.record, null, 2)),
      h('h3', {}, 'The password wrap, attacked for real'),
      h('p', { 'data-field': 'attack' }, opened
        ? `Found “${a.found}” at guess ${a.guesses} of the ${GUESS_LIST.length}-entry list, after ${ms(a.totalMs)} (${ms(a.msPerGuess)} per guess under ${kdfLabel(kdf)}).`
        : a.finished
          ? `All ${GUESS_LIST.length} guesses tried in ${ms(a.totalMs)}; none opened the wrap. The password is not on the list.`
          : `Not completed within the ${ATTACK_BUDGET_MS / 1000}-second budget: ${a.guesses} of ${GUESS_LIST.length} guesses tried at ${ms(a.msPerGuess)} each; the whole list would take about ${duration(fullList)} on this device.`),
      opened ? h('p', {}, 'The vault key it unwrapped has fingerprint ', h('code', {}, await fingerprint(a.key!)), ' — the vault’s own.') : '',
      h('h3', {}, 'Every wrap, from the thief’s side'),
      h('div', { class: 'table-wrap', role: 'region', 'aria-label': 'What a breach yields for each wrap', tabindex: '0' },
        h('table', { class: 'compare-table', id: 'br-table' },
          h('caption', { class: 'sr-caption' }, 'For each recovery path, what the stolen database holds and what an offline attack costs'),
          h('thead', {}, h('tr', {}, ...['Path', 'In the stolen database', 'Offline attack', 'Cost on this device'].map((c) => h('th', { scope: 'col' }, c)))),
          h('tbody', {},
            h('tr', { 'data-path': 'password' }, h('th', { scope: 'row' }, 'Password'), h('td', {}, 'salt, KDF settings, the wrap'), h('td', {}, 'guess down a list; the GCM tag confirms a hit'), h('td', {}, opened ? `found in ${ms(a.totalMs)}` : `${duration(fullList)} for this list; more for a longer one`)),
            h('tr', { 'data-path': 'code' }, h('th', { scope: 'row' }, 'Recovery code'), h('td', {}, 'the wrap'), h('td', {}, 'guess 128 random bits: 2^127 guesses on average'), h('td', { 'data-field': 'code-years' }, `about 10^${Math.floor(codeYears)} years at ${ms(code.msPerGuess)} per guess`)),
            h('tr', { 'data-path': 'trustees' }, h('th', { scope: 'row' }, 'Trustees'), h('td', {}, 'nothing: the shares are on the trustees’ devices'), h('td', {}, 'none — fewer than k shares say nothing'), h('td', {}, '—')),
            h('tr', { 'data-path': 'device' }, h('th', { scope: 'row' }, 'Device'), h('td', {}, 'nothing: the device key never leaves the phone'), h('td', {}, 'none'), h('td', {}, '—')),
            h('tr', { 'data-path': 'escrow' }, h('th', { scope: 'row' }, 'Escrow'), h('td', {}, 'off in this vault'), h('td', {}, 'exhibit 06'), h('td', {}, '—')),
          ),
        ),
      ),
      opened
        ? verdict('alarm', `BREACHED — THE PASSWORD WRAP FELL TO AN OFFLINE GUESS AFTER ${a.guesses} TRIES. No server was asked, so no limit applied.`)
        : verdict('pass', a.finished ? 'NOT FOUND — the password is not on the list; the code, trustee and device paths give the thief nothing to try.' : 'NOT COMPLETED WITHIN THE BUDGET — each guess costs a full KDF run.'),
      rawData('br-raw', 'The attack as data', { kdf, password, record: v.record, vaultKey: toHex(v.vaultKey), found: a.found, guesses: a.guesses, finished: a.finished, msPerGuess: a.msPerGuess, codeMsPerGuess: code.msPerGuess, codeAnyOpened: code.anyOpened }),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', opened ? 'password-cracked' : a.finished ? 'not-on-list' : 'not-completed');
  }

  // ── A PIN behind a guess counter ──────────────────────────────────────────
  let pinRec: PinRecord | null = null;
  let pin = '';
  let secret: Uint8Array | null = null;
  let guard = new PinGuard(null);
  const pinIn = numberInput('pin-try', '', 6);
  pinIn.setAttribute('inputmode', 'numeric');
  const tryBtn = h('button', { type: 'button', class: 'btn btn-ghost', id: 'pin-try-btn' }, 'Try this PIN at the guard');
  const stealBtn = h('button', { type: 'button', class: 'btn btn-primary', id: 'pin-steal' }, 'Steal the guarded record and search it offline');
  const newBtn = h('button', { type: 'button', class: 'btn btn-ghost', id: 'pin-new' }, 'Draw a new PIN');
  const pinState = h('p', { id: 'pin-state', role: 'status', 'aria-live': 'polite' }, '');
  const pinOut = h('div', { id: 'pin-out', 'aria-live': 'polite' });

  async function drawPin(): Promise<void> {
    const r = webRandom(2);
    pin = String(((r[0] << 8) | r[1]) % 10_000).padStart(4, '0');
    secret = webRandom(32);
    pinRec = await pinRecord(pin, secret);
    guard = new PinGuard(pinRec);
    pinState.textContent = `A new PIN is set. The guard allows ${PIN_LIMIT} wrong tries.`;
    pinOut.replaceChildren();
  }
  async function tryPin(): Promise<void> {
    const r = await guard.attempt(pinIn.value.trim());
    pinState.textContent = `${r.message} (${guard.left} left.)`;
    pinState.dataset.left = String(guard.left);
    pinState.dataset.destroyed = String(guard.isDestroyed);
  }
  async function steal(): Promise<void> {
    if (!pinRec || !secret) return;
    stealBtn.setAttribute('disabled', '');
    pinOut.setAttribute('aria-busy', 'true');
    const s = await searchPins(pinRec);
    pinOut.removeAttribute('aria-busy');
    stealBtn.removeAttribute('disabled');
    const ok = sameKey(s.secret, secret);
    pinOut.replaceChildren(
      h('p', { 'data-field': 'pin-search' }, `Offline, with no counter: PIN ${s.pin ?? 'not found'} after ${int(s.tried)} tries in ${ms(s.ms)} (PBKDF2 with ${int(pinRec.iterations)} iterations per try). This search is real computation on this device; the ten-try limit above is the modelled guard’s rule, and it never touched the stolen copy.`),
      ok
        ? verdict('alarm', `THE STOLEN RECORD GAVE UP THE PIN IN ${int(s.tried)} TRIES — the 10-try limit was a rule of the guard, not of the cryptography.`)
        : verdict('fail', 'THE SEARCH DID NOT FIND THE PIN.'),
      rawData('pin-raw', 'The guarded record and the search as data', { record: pinRec, pin, found: s.pin, tried: s.tried }),
    );
    pinOut.querySelector('.verdict')?.setAttribute('data-verdict', ok ? 'pin-found-offline' : 'pin-not-found');
  }
  tryBtn.addEventListener('click', () => void tryPin());
  stealBtn.addEventListener('click', () => void steal());
  newBtn.addEventListener('click', () => void drawPin());

  run.addEventListener('click', () => void attack());
  root.replaceChildren(
    panelIntro(
      'The server is breached',
      'End-to-end encryption is meant for exactly this day: someone copies the provider’s whole database. They get every user’s record — salts, KDF settings and wraps. They cannot ask the server anything, but they do not need to: each wrap carries its own test (the GCM tag), so they can guess offline, as fast as their hardware allows, with no limit on tries.',
      'Pick a password and a KDF, then run the attack: the page really derives a key for each entry of a 256-entry guess list and tries it on the stolen password wrap.',
    ),
    h('fieldset', { class: 'controls' }, h('legend', {}, 'The victim’s vault'),
      control('br-password', 'The user’s password', selectWrap(pwSel)),
      control('br-kdf', 'The provider’s KDF setting', selectWrap(kdfSel)),
      h('div', { class: 'action-row' }, run),
    ),
    progress,
    out,
    h('details', { class: 'disclosure', id: 'br-list' }, h('summary', {}, 'The attacker’s 256-entry guess list'),
      h('p', { class: 'help' }, `Sixteen common words, each with sixteen common endings, ranked ending first — an invented list built the way crackers build theirs (a wordlist plus rules). Entry 1 is “${GUESS_LIST[0]}”; entry 256 is “${GUESS_LIST[255]}”.`),
      h('pre', { class: 'listing', tabindex: '0', role: 'region', 'aria-label': 'The guess list' }, GUESS_LIST.map((w, i) => `${String(i + 1).padStart(3, ' ')}  ${w}`).join('\n')),
    ),
    h('h3', {}, 'A four-digit PIN needs a guard'),
    h('p', {}, `A PIN has only 10,000 values, so no KDF can protect it from an offline search. Deployed designs keep the PIN-protected record inside hardware that counts wrong tries: Apple’s escrow HSMs allow ${PIN_LIMIT} attempts and then destroy the record; Signal’s secure value recovery uses an SGX enclave to cap guesses. Below, the guard is a model of that rule in this page — not hardware.`),
    h('ul', { class: 'plain-list', role: 'list', id: 'pin-modes' },
      h('li', { 'data-mode': 'modelled' }, h('strong', {}, 'Modelled enforcement: '), 'trying a PIN at the guard. The counter and the destruction are a state machine in this page.'),
      h('li', { 'data-mode': 'real' }, h('strong', {}, 'Real computation: '), 'the offline search of a stolen copy. Every try runs PBKDF2 and an AES-GCM open, with nothing counting.'),
    ),
    h('fieldset', { class: 'controls' }, h('legend', {}, 'The guarded PIN'),
      control('pin-try', 'Guess the PIN (four digits)', pinIn),
      h('div', { class: 'action-row' }, tryBtn, stealBtn, newBtn),
    ),
    pinState,
    pinOut,
    note('caveat', 'The guard here is a state machine in JavaScript. What makes a real one hold is tamper-resistant hardware and attestation; if the record ever leaves it — a breach of the enclave, a firmware bug, an insider — the search above is what remains.'),
    threatModel({
      attacker: 'Whoever copied the provider’s database (and, for the PIN, the guarded record itself).',
      access: 'Every stored value, and unlimited offline computation. No access to devices, paper codes or trustees.',
      trusted: 'AES-256-GCM, the KDFs, HKDF; for the online PIN, the guard’s counter.',
      success: 'A wrap opened: the vault key recovered without the user.',
      notShown: 'Faster hardware than this browser — the costs here are this device’s, and an attacker’s are lower.',
    }),
  );
  void drawPin();
}
