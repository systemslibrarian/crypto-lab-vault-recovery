import { fingerprint, fromHex, toHex } from '../vault/bytes';
import { open } from '../vault/aead';
import { CEREMONY_REFUSAL, startCeremony, type Ceremony, type CeremonyRun, type RelayMode } from '../vault/ceremony';
import { createVault, recoverWithCode, recoverWithDevice, rotate, sameKey, type Vault } from '../vault/vault';
import { abbrevHex } from './fmt';
import { control, h, note, panelIntro, rawData, select, selectWrap, threatModel, verdict } from './dom';

const FAST = { name: 'PBKDF2-HMAC-SHA256', iterations: 1_000 } as const;

export function renderDevicePanel(root: HTMLElement): void {
  // ── Old device present ─────────────────────────────────────────────────────
  const mode = select('dv-mode', [['honest', 'The server relays honestly'], ['swap', 'The server swaps in its own keys'], ['reopen', 'The server opens a different key from the one it committed to']], 'honest');
  const start = h('button', { type: 'button', class: 'btn btn-primary', id: 'dv-start' }, 'Start the transfer');
  const sendBtn = h('button', { type: 'button', class: 'btn btn-primary', id: 'dv-send', disabled: true }, 'The codes match — send the key');
  const stopBtn = h('button', { type: 'button', class: 'btn btn-ghost', id: 'dv-stop', disabled: true }, 'The codes differ — stop');
  const out = h('div', { id: 'dv-out', 'aria-live': 'polite' });
  const result = h('div', { id: 'dv-result', 'aria-live': 'polite' });
  const session = h('p', { class: 'help', id: 'dv-session', role: 'status' }, 'No transfer is running.');
  let ceremony: Ceremony | null = null;
  let key: Uint8Array | null = null;

  const showRun = (r: CeremonyRun): HTMLElement[] => [
    h('ol', { class: 'steps', id: 'dv-steps' },
      h('li', {}, 'Old phone → server → new phone: a commitment to an ephemeral key, ', h('code', {}, abbrevHex(r.commitmentSeen)), '.'),
      h('li', {}, 'New phone → server → old phone: the new phone’s public key. Sent ', h('code', {}, abbrevHex(r.nPubTrue)), '; the old phone received ', h('code', {}, abbrevHex(r.nPubSeenByOld)), r.nPubSeenByOld === r.nPubTrue ? ' (the same).' : ' — a different key.'),
      h('li', {}, 'Old phone opens its commitment. The new phone checks it: ', r.commitmentOk ? '✓ SHA-256 of the opened key is the commitment.' : '✕ SHA-256 of the opened key is not the commitment — the new phone aborts here.'),
      h('li', {}, r.commitmentOk ? 'Both phones show a code from both public keys they hold.' : 'The new phone shows no code: it refused the opened key before computing one.'),
    ),
    h('div', { class: 'sig-pair' },
      h('div', { class: 'both-sides' }, h('p', { class: 'field-label' }, 'Old phone shows'), h('p', { class: 'metric-value', id: 'dv-code-old' }, r.codeOld)),
      h('div', { class: 'both-sides' }, h('p', { class: 'field-label' }, 'New phone shows'), r.codeNew === null
        ? h('p', { id: 'dv-code-new', 'data-aborted': 'true' }, 'Aborted: commitment mismatch')
        : h('p', { class: 'metric-value', id: 'dv-code-new' }, r.codeNew)),
    ),
    h('p', { 'data-field': 'codes' }, !r.commitmentOk ? '✕ No comparison: the new phone aborted before showing a code.' : r.codesMatch ? '✓ The six digits are the same on both screens.' : '✕ The six digits differ.'),
  ];

  async function begin(): Promise<void> {
    start.setAttribute('disabled', '');
    result.replaceChildren();
    key = crypto.getRandomValues(new Uint8Array(32));
    ceremony = await startCeremony(mode.value as RelayMode);
    start.removeAttribute('disabled');
    out.replaceChildren(...showRun(ceremony.run));
    if (ceremony.state() === 'aborted') {
      // Step 3 failed: the session is over before anyone compares anything.
      const c = ceremony;
      ceremony = null;
      const o = await c.decide('codes-match', key);
      session.textContent = 'This session aborted at step 3 and is retired. A new transfer draws a fresh ephemeral key.';
      session.dataset.state = o.state;
      result.replaceChildren(
        verdict('fail', `REFUSED — ${CEREMONY_REFUSAL.commitment}`),
        rawData('dv-raw', 'The transfer as data', { ...o.run, sent: null, state: o.state, status: o.status, reason: o.reason }),
      );
      result.querySelector('.verdict')?.setAttribute('data-verdict', 'commitment-mismatch');
      return;
    }
    session.textContent = 'This session is waiting for you to compare the codes. It ends at your decision.';
    session.dataset.state = ceremony.state();
    sendBtn.removeAttribute('disabled');
    stopBtn.removeAttribute('disabled');
  }

  async function decide(send: boolean): Promise<void> {
    if (!ceremony || !key) return;
    const c = ceremony;
    sendBtn.setAttribute('disabled', '');
    stopBtn.setAttribute('disabled', '');
    ceremony = null;
    const o = await c.decide(send ? 'codes-match' : 'codes-differ', key);
    session.textContent = `This session is retired (${o.state}). Deciding again is refused; a new transfer draws a fresh ephemeral key.`;
    session.dataset.state = o.state;
    if (o.status !== 'sent' || !o.run.sent) {
      result.replaceChildren(
        o.status === 'stopped'
          ? verdict('pass', 'STOPPED — the old phone sent nothing. Enroll the new phone from your recovery code instead (below).')
          : verdict('fail', `REFUSED — ${o.reason}`),
        rawData('dv-raw', 'The transfer as data', { ...o.run, sent: null, state: o.state, status: o.status, reason: o.reason }),
      );
      result.querySelector('.verdict')?.setAttribute('data-verdict', o.status === 'stopped' ? 'stopped' : 'refused');
      return;
    }
    const s = o.run.sent;
    const v = s.serverGot
      ? verdict('alarm', `${o.comparison === 'override' ? 'YOU OVERRODE THE COMPARISON: THE CODES DIFFERED AND YOU SENT ANYWAY — ' : ''}THE SERVER OPENED THE TRANSFER: IT HAS THE VAULT KEY, AND THE NEW PHONE GOT IT TOO, SO NOTHING LOOKS WRONG.`)
      : s.newDeviceGot
        ? verdict('pass', 'ENROLLED — the codes matched and you said so; the new phone opened the transfer, and the server relayed only public keys and ciphertext.')
        : verdict('fail', 'THE NEW PHONE COULD NOT OPEN THE TRANSFER.');
    result.replaceChildren(
      h('p', {}, `Vault key fingerprint ${await fingerprint(key)}. New phone opened it: ${s.newDeviceGot ? 'yes' : 'no'}. Server opened it: ${s.serverGot ? 'yes' : 'no'}. Your decision: “the codes match” — ${o.comparison === 'authenticated' ? 'and they did (an authenticated comparison).' : 'but they did not (an override: the old phone cannot tell the difference).'}`),
      v,
      rawData('dv-raw', 'The transfer as data', { ...o.run, state: o.state, status: o.status, comparison: o.comparison, vaultKey: toHex(key) }),
    );
    result.querySelector('.verdict')?.setAttribute('data-verdict', s.serverGot ? 'server-has-key' : s.newDeviceGot ? 'enrolled' : 'failed');
  }

  // ── Old device lost ────────────────────────────────────────────────────────
  const rotateBox = h('input', { type: 'checkbox', id: 'lost-rotate' }) as HTMLInputElement;
  rotateBox.checked = true;
  const lostBtn = h('button', { type: 'button', class: 'btn btn-primary', id: 'lost-run' }, 'Lose the phone and recover');
  const lostOut = h('div', { id: 'lost-out', 'aria-live': 'polite' });

  async function lose(): Promise<void> {
    lostBtn.setAttribute('disabled', '');
    lostOut.setAttribute('aria-busy', 'true');
    const v: Vault = await createVault({ password: 'river-otter-lantern', note: 'Medical records, 2024–2026.', kdf: FAST, k: 2, n: 3, escrow: false }, undefined, 'Old phone');
    const lostKey = v.device.key;
    const lostWrap = v.device.wrap;
    // The thief's view: the lost phone still holds its device key and wrap, so it holds the vault key.
    const thiefKey = (await recoverWithDevice(v.record, lostKey, lostWrap)).key!;
    // You, on a new phone: the printed code opens the vault.
    const viaCode = await recoverWithCode(v.record, v.code);
    let next: Vault;
    if (rotateBox.checked) next = await rotate(v, 'New phone');
    else {
      // Only the lost phone's entry is removed; the vault key and every wrap stay as they were.
      next = { ...v, record: { ...v.record, devices: ['New phone'] } };
    }
    const thiefOpens = (await open(thiefKey, fromHex(next.record.note), 'note')) !== null;
    // What the lost phone copied before it was lost: the note's ciphertext from before recovery.
    const thiefOpensOldCopy = (await open(thiefKey, fromHex(v.record.note), 'note')) !== null;
    const oldCodeOpens = (await recoverWithCode(next.record, v.code)).note !== null;
    const newPathOpens = (await recoverWithCode(next.record, next.code)).note !== null;
    lostOutReady();
    const ok = sameKey(viaCode.key, v.vaultKey) && !thiefOpens && newPathOpens && !oldCodeOpens;
    lostOut.replaceChildren(
      h('ol', { class: 'steps' },
        h('li', {}, `The phone is gone. It still holds its device key, and with it the vault key (fingerprint ${await fingerprint(thiefKey)}).`),
        h('li', {}, `On a new phone, the printed recovery code opens the vault: ${viaCode.note ? `“${viaCode.note}”` : viaCode.reason}`),
        h('li', {}, rotateBox.checked
          ? 'Rotate: a fresh vault key re-encrypts the note, every path is wrapped again, a new recovery code is printed, and new trustee shares go out.'
          : 'Revoke only: the lost phone is removed from the account’s device list. The vault key and every wrap stay the same.'),
      ),
      h('ul', { class: 'check-list', id: 'lost-checks', role: 'list', 'aria-label': 'What the lost phone and the old code can still do' },
        h('li', { class: `check ${thiefOpens ? 'check-fail' : 'check-pass'}`, 'data-check': 'thief', 'data-ok': String(!thiefOpens) }, h('span', { class: 'check-icon', 'aria-hidden': 'true' }, thiefOpens ? '✕' : '✓'), h('span', {}, thiefOpens ? 'The lost phone’s key still opens the vault.' : 'The lost phone’s key no longer opens the vault (GCM refuses it).')),
        h('li', { class: `check ${oldCodeOpens ? 'check-fail' : 'check-pass'}`, 'data-check': 'old-code', 'data-ok': String(!oldCodeOpens) }, h('span', { class: 'check-icon', 'aria-hidden': 'true' }, oldCodeOpens ? '✕' : '✓'), h('span', {}, oldCodeOpens ? 'The used recovery code still opens the vault.' : 'The used recovery code is spent: it no longer opens anything.')),
        h('li', { class: `check ${newPathOpens ? 'check-pass' : 'check-fail'}`, 'data-check': 'new-code', 'data-ok': String(newPathOpens) }, h('span', { class: 'check-icon', 'aria-hidden': 'true' }, newPathOpens ? '✓' : '✕'), h('span', {}, `The current recovery code (${next.code.slice(0, 5)}…) opens the vault.`)),
      ),
      h('p', { 'data-field': 'old-copy' }, thiefOpensOldCopy
        ? 'The copy of the note the lost phone already held still opens under its key — with or without rotation. Rotation protects what is stored from now on, not what was already copied.'
        : 'The lost phone’s key does not open the copy of the note it held.'),
      ok
        ? verdict('pass', 'RECOVERED AND ROTATED — the new phone is in, and the lost phone holds a key that opens nothing stored from now on (what it already copied, it keeps).')
        : verdict('alarm', 'RECOVERED, BUT THE LOST PHONE STILL OPENS THE VAULT — removing a device does not take back a key it already holds.'),
      rawData('lost-raw', 'The recovery as data', { rotated: rotateBox.checked, lostDeviceVaultKey: toHex(thiefKey), noteBefore: v.record.note, thiefOpensOldCopy, noteAfter: next.record.note, oldCode: v.code, newCode: next.code, salt: next.record.salt, codeWrap: next.record.wraps.code, thiefOpens, oldCodeOpens, newPathOpens }),
    );
    lostOut.querySelector('.verdict')?.setAttribute('data-verdict', ok ? 'rotated' : 'lost-phone-still-opens');
  }
  function lostOutReady(): void {
    lostOut.removeAttribute('aria-busy');
    lostBtn.removeAttribute('disabled');
  }

  start.addEventListener('click', () => void begin());
  sendBtn.addEventListener('click', () => void decide(true));
  stopBtn.addEventListener('click', () => void decide(false));
  mode.addEventListener('change', () => {
    ceremony = null;
    out.replaceChildren();
    result.replaceChildren();
    session.textContent = 'The server changed: the previous transfer was retired. Start a new one.';
    session.dataset.state = 'retired';
    sendBtn.setAttribute('disabled', '');
    stopBtn.setAttribute('disabled', '');
  });
  lostBtn.addEventListener('click', () => void lose());

  root.replaceChildren(
    panelIntro(
      'The lost-device ceremony',
      'A new phone has none of your keys. If the old phone is still in your hand, it can hand the vault key over — but through the provider’s server, which could swap in a key of its own on the way. If the old phone is gone, the new one must come in through recovery, and the lost phone must be shut out.',
      'The transfer below is real ECDH P-256, HKDF and AES-256-GCM. The two phones then show a six-digit code computed from the public keys each one holds. If the server swapped keys, the codes differ — and only you, looking at both screens, can notice.',
    ),
    h('h3', {}, 'The old phone is still here'),
    h('fieldset', { class: 'controls' }, h('legend', {}, 'The transfer'),
      control('dv-mode', 'The server in the middle', selectWrap(mode)),
      h('div', { class: 'action-row' }, start),
    ),
    out,
    h('div', { class: 'action-row' }, sendBtn, stopBtn),
    session,
    result,
    h('p', { class: 'help' }, 'Why the commitment comes first: the old phone commits to its key before it sees the new phone’s. A server that swaps keys has to fix its own keys before it learns the honest ones, so it cannot search a million key pairs for two that happen to give the same six digits. A server that tries to change its key after seeing the others’ is caught by the commitment (the third setting). The idea is Vaudenay’s (2005); his protocol and its theorem differ from this simpler construction, so the page claims no proof for it.'),
    note('caveat', 'What this exhibit assumes. The comparison is authentic: you see both screens yourself, and the server cannot change what they show. Each session is fresh and single-use — your decision retires it, and a new transfer draws a new ephemeral key. A dishonest server still gets one chance in a million per session that the codes match anyway, and every retry is another chance, so codes that differ are an alarm, not a reason to try again. Pressing “the codes match” when they do not is an override, not an authentication: the old phone cannot tell the two apart. The three servers here are fixed scripts, not every possible attacker.'),
    h('h3', {}, 'The old phone is gone'),
    h('fieldset', { class: 'controls' }, h('legend', {}, 'Recover and shut the old phone out'),
      h('div', { class: 'check-control' }, rotateBox, h('label', { for: 'lost-rotate' }, 'Rotate the vault key after recovering (not just remove the device)')),
      h('div', { class: 'action-row' }, lostBtn),
    ),
    lostOut,
    threatModel({
      attacker: 'The provider’s server, relaying the transfer, which may substitute its own public keys; and whoever has the lost phone.',
      access: 'Every message between the phones; the lost phone’s storage.',
      trusted: 'You, comparing two six-digit codes; ECDH P-256, HKDF and AES-256-GCM.',
      success: 'The server ends up with the vault key, or the lost phone can still read the vault.',
      notShown: 'Anything the lost phone read before it was lost — rotation protects what is stored after it, not what was already copied.',
    }),
  );
}
