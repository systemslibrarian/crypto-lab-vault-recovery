import { fingerprint, toHex } from '../vault/bytes';
import { groupCode, parseCode } from '../vault/code';
import { impliedMissingShares } from '../vault/shamir';
import { createVault, recoverWithCode, recoverWithTrustees, sameKey, TRUSTEES, type Vault } from '../vault/vault';
import { control, h, panelIntro, rawData, select, selectWrap, threatModel, verdict } from './dom';

const FAST = { name: 'PBKDF2-HMAC-SHA256', iterations: 1_000 } as const;

export function renderRecoveryPanel(root: HTMLElement): void {
  let vault: Vault | null = null;
  const codeShown = h('code', { id: 'rc-code', 'data-field': 'code' }, '…');
  const typed = h('input', { id: 'rc-typed', class: 'mono-input', type: 'text', autocomplete: 'off', spellcheck: 'false', size: '34' }) as HTMLInputElement;
  const copyBtn = h('button', { type: 'button', class: 'btn btn-ghost', id: 'rc-copy' }, 'Type the printed code');
  const typoBtn = h('button', { type: 'button', class: 'btn btn-ghost', id: 'rc-typo' }, 'Make one typo');
  const openBtn = h('button', { type: 'button', class: 'btn btn-primary', id: 'rc-open' }, 'Open with this code');
  const codeOut = h('div', { id: 'rc-out', 'aria-live': 'polite' });

  const kSel = select('tr-k', [['2', '2'], ['3', '3'], ['4', '4']], '3');
  const nSel = select('tr-n', [['3', '3'], ['5', '5'], ['7', '7']], '5');
  const boxes = h('div', { id: 'tr-boxes' });
  const trBtn = h('button', { type: 'button', class: 'btn btn-primary', id: 'tr-run' }, 'Rebuild the key from the answering trustees');
  const trOut = h('div', { id: 'tr-out', 'aria-live': 'polite' });
  let trVault: Vault | null = null;

  async function newVault(): Promise<void> {
    vault = await createVault({ password: 'not used here', note: 'Seed phrase backup, sheet 2.', kdf: FAST, k: 2, n: 3, escrow: false });
    codeShown.textContent = groupCode(vault.code);
    typed.value = '';
  }

  async function openCode(): Promise<void> {
    if (!vault) return;
    const v = vault;
    const parsed = parseCode(typed.value);
    const r = await recoverWithCode(v.record, typed.value);
    const ok = sameKey(r.key, v.vaultKey) && r.note !== null;
    codeOut.replaceChildren(
      parsed.ok ? h('p', {}, 'Parsed to 16 bytes: ', h('code', { 'data-field': 'parsed' }, toHex(parsed.bytes)), '. HKDF-SHA256 turns them into the key that opens the code wrap.') : '',
      ok
        ? verdict('pass', `OPENED — the code’s 128 bits rebuilt the vault key (fingerprint ${await fingerprint(v.vaultKey)}) and the note reads “${r.note}”.`)
        : verdict('fail', `REFUSED — ${r.reason}`),
      rawData('rc-raw', 'The code, its salt and wrap as data', { code: v.code, typed: typed.value, salt: v.record.salt, codeWrap: v.record.wraps.code, vaultKey: toHex(v.vaultKey), parsed: parsed.ok ? toHex(parsed.bytes) : null, opened: ok }),
    );
    codeOut.querySelector('.verdict')?.setAttribute('data-verdict', ok ? 'code-opened' : parsed.ok ? 'code-wrong' : 'code-malformed');
  }

  function drawBoxes(): void {
    const n = Number(nSel.value);
    const k = Number(kSel.value);
    boxes.replaceChildren(...TRUSTEES.slice(0, n).map((name, i) => {
      const input = h('input', { type: 'checkbox', id: `tr-ans-${i}` }) as HTMLInputElement;
      input.checked = i < k;
      return h('div', { class: 'check-control' }, input, h('label', { for: `tr-ans-${i}` }, `${name} (share ${i + 1}) answers`));
    }));
  }

  async function rebuild(): Promise<void> {
    const k = Number(kSel.value);
    const n = Number(nSel.value);
    if (k > n) {
      trOut.replaceChildren(verdict('fail', `REFUSED — a threshold of ${k} needs at least ${k} trustees.`));
      trOut.querySelector('.verdict')?.setAttribute('data-verdict', 'bad-threshold');
      return;
    }
    if (!trVault || trVault.record.trustees.k !== k || trVault.record.trustees.n !== n) {
      trVault = await createVault({ password: 'not used here', note: 'Seed phrase backup, sheet 2.', kdf: FAST, k, n, escrow: false });
    }
    const v = trVault;
    const answering = v.shares.filter((_, i) => (document.getElementById(`tr-ans-${i}`) as HTMLInputElement | null)?.checked);
    const r = await recoverWithTrustees(v.record, answering);
    const ok = sameKey(r.key, v.vaultKey) && r.note !== null;
    const missing = v.shares.find((s) => !answering.includes(s));
    const implied = answering.length === k - 1 && missing ? impliedMissingShares(answering, 0, missing.x) : null;
    trOut.replaceChildren(
      h('div', { class: 'table-wrap', role: 'region', 'aria-label': 'Each trustee’s share', tabindex: '0' },
        h('table', { class: 'kat-table compact', id: 'tr-table' },
          h('caption', { class: 'sr-caption' }, 'Each trustee, the x of its share, the first bytes of the share, and whether it answered'),
          h('thead', {}, h('tr', {}, ...['Trustee', 'x', 'Share (first 8 bytes)', 'Answered'].map((c) => h('th', { scope: 'col' }, c)))),
          h('tbody', {}, ...v.shares.map((s, i) => h('tr', { 'data-x': String(s.x) }, h('td', {}, TRUSTEES[i]), h('td', {}, String(s.x)), h('td', {}, toHex(s.y.subarray(0, 8))), h('td', {}, answering.includes(s) ? '✓' : '—')))),
        ),
      ),
      r.key ? h('p', {}, `Interpolated at x = 0 from ${answering.length} share${answering.length === 1 ? '' : 's'}: key fingerprint `, h('code', {}, await fingerprint(r.key)), '; the vault key’s is ', h('code', {}, await fingerprint(v.vaultKey)), '.') : '',
      implied
        ? h('p', { 'data-field': 'implied' }, `With ${k - 1} shares, every one of the 256 values of the key’s first byte is still possible: each one is matched by a different share ${TRUSTEES[missing!.x - 1]} could hold (${new Set(implied).size} distinct). The shares alone rule nothing out.`)
        : '',
      ok
        ? verdict('pass', `REBUILT — ${answering.length} of ${n} trustees answered, at least the threshold ${k}, and the note decrypts.`)
        : verdict('fail', `NOT REBUILT — ${answering.length} of ${n} answered; the threshold is ${k}. ${r.reason}`),
      rawData('tr-raw', 'The shares and the vault key as data', { k, n, shares: v.shares.map((s) => ({ x: s.x, y: toHex(s.y) })), answering: answering.map((s) => s.x), vaultKey: toHex(v.vaultKey), rebuilt: r.key ? toHex(r.key) : null, impliedDistinct: implied ? new Set(implied).size : null }),
    );
    trOut.querySelector('.verdict')?.setAttribute('data-verdict', ok ? 'rebuilt' : 'below-threshold');
  }

  copyBtn.addEventListener('click', () => { if (vault) typed.value = groupCode(vault.code); });
  typoBtn.addEventListener('click', () => {
    const s = typed.value || (vault ? groupCode(vault.code) : '');
    const i = s.search(/[0-9A-Z]/);
    if (i >= 0) typed.value = s.slice(0, i) + (s[i] === 'A' ? 'B' : 'A') + s.slice(i + 1);
  });
  openBtn.addEventListener('click', () => void openCode());
  trBtn.addEventListener('click', () => void rebuild());
  for (const s of [kSel, nSel]) s.addEventListener('change', () => { drawBoxes(); trOut.replaceChildren(); });

  root.replaceChildren(
    panelIntro(
      'Recovery codes and trustees',
      'Two ways back that do not depend on remembering anything. A recovery code is randomness you print: 128 random bits, far too many to guess, which is why it needs no slow KDF (1Password’s Secret Key and WhatsApp’s 64-digit backup key are the same idea). Trustees are people you choose: the vault key is split so that any k of them together can rebuild it, and fewer learn nothing.',
    ),
    h('h3', {}, 'A printed recovery code'),
    h('p', {}, 'Your code: ', codeShown, '. It is 26 characters of Crockford base32: 130 bits, of which the last two are always zero. Letters that look alike (I, L, O) are read as digits; U is not used.'),
    h('fieldset', { class: 'controls' }, h('legend', {}, 'Type the code back'),
      control('rc-typed', 'Recovery code', typed),
      h('div', { class: 'action-row' }, copyBtn, typoBtn, openBtn),
    ),
    codeOut,
    h('h3', {}, 'Trustees: k of n'),
    h('p', {}, 'Each byte of the vault key is the constant term of its own random polynomial over GF(2^8); trustee i holds every polynomial’s value at x = i (Shamir, 1979). Lagrange interpolation at x = 0 rebuilds the key from any k shares.'),
    h('fieldset', { class: 'controls' }, h('legend', {}, 'Who answers?'),
      control('tr-k', 'Threshold k', selectWrap(kSel)),
      control('tr-n', 'Trustees n', selectWrap(nSel)),
      boxes,
      h('div', { class: 'action-row' }, trBtn),
    ),
    trOut,
    threatModel({
      attacker: 'Someone who finds part of your recovery material: a code with a typo, or fewer than k trustees’ shares.',
      access: 'The server’s record, plus whatever shares or code characters they hold.',
      trusted: 'HKDF, AES-256-GCM and the GF(2^8) arithmetic in this page.',
      success: 'The vault key rebuilt from less than the full code or fewer than k shares.',
      notShown: 'Trustees colluding (k of them can always rebuild the key, by design), or how a trustee checks it is really you asking.',
    }),
  );
  drawBoxes();
  void newVault();
}
