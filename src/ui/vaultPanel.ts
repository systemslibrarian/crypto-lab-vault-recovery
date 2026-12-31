import { fingerprint, toHex } from '../vault/bytes';
import { groupCode } from '../vault/code';
import { kdfLabel, type PasswordKdf } from '../vault/kdf';
import { createVault, recoverWithCode, recoverWithDevice, recoverWithEscrow, recoverWithPassword, recoverWithTrustees, sameKey, TRUSTEES, type Recovery, type Vault } from '../vault/vault';
import { control, h, note, panelIntro, rawData, select, selectWrap, threatModel, verdict } from './dom';

export const KDF_CHOICES: Record<string, PasswordKdf> = {
  argon2id: { name: 'Argon2id', t: 2, m: 19 * 1024, p: 1 },
  pbkdf2: { name: 'PBKDF2-HMAC-SHA256', iterations: 600_000 },
};

const PATH_LABEL: Record<Recovery['path'], [string, string]> = {
  device: ['Device key', 'the key stored on this phone'],
  password: ['Password', 'the password you typed above, through the KDF'],
  code: ['Recovery code', 'the 26-character code you printed'],
  trustees: ['Trustees', 'shares from Ana, Chen and Eli (3 of 5)'],
  escrow: ['Escrow', 'the provider’s escrow key'],
};

export function renderVaultPanel(root: HTMLElement): void {
  const noteIn = h('textarea', { id: 'vt-note', class: 'mono-input msg-input', rows: '2', spellcheck: 'false' }, 'Wi-Fi password for the cabin: blue-heron-47.') as HTMLTextAreaElement;
  const pw = h('input', { id: 'vt-password', class: 'mono-input', type: 'text', value: 'sunshine2024', autocomplete: 'off', spellcheck: 'false', size: '24' }) as HTMLInputElement;
  const kdf = select('vt-kdf', [['argon2id', 'Argon2id, 19 MiB, 2 passes'], ['pbkdf2', 'PBKDF2-HMAC-SHA256, 600,000 iterations']], 'argon2id');
  const escrow = h('input', { id: 'vt-escrow', type: 'checkbox' }) as HTMLInputElement;
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'vt-run' }, 'Create the vault and open it every way');
  const out = h('div', { id: 'vt-out', 'aria-live': 'polite' });
  let generation = 0;

  async function render(): Promise<void> {
    const mine = ++generation;
    if (pw.value.length === 0) {
      pw.setAttribute('aria-invalid', 'true');
      out.replaceChildren(verdict('fail', 'REFUSED — the vault needs a password. Type an example one; nothing here leaves the page.'));
      out.querySelector('.verdict')?.setAttribute('data-verdict', 'empty-password');
      return;
    }
    pw.removeAttribute('aria-invalid');
    out.setAttribute('aria-busy', 'true');
    run.setAttribute('disabled', '');
    const v: Vault = await createVault({ password: pw.value, note: noteIn.value, kdf: KDF_CHOICES[kdf.value], k: 3, n: 5, escrow: escrow.checked });
    const runs = [
      await recoverWithDevice(v.record, v.device.key, v.device.wrap),
      await recoverWithPassword(v.record, pw.value),
      await recoverWithCode(v.record, groupCode(v.code)),
      await recoverWithTrustees(v.record, [v.shares[0], v.shares[2], v.shares[4]]),
      ...(v.escrowKey ? [await recoverWithEscrow(v.record, v.escrowKey)] : []),
    ];
    if (mine !== generation) return;
    out.removeAttribute('aria-busy');
    run.removeAttribute('disabled');
    const vaultFp = await fingerprint(v.vaultKey);
    const rows = await Promise.all(runs.map(async (r) => ({ r, fp: r.key ? await fingerprint(r.key) : '—', same: sameKey(r.key, v.vaultKey) && r.note === noteIn.value })));
    const all = rows.every((x) => x.same);
    out.replaceChildren(
      h('div', { class: 'both-sides' },
        h('h3', {}, 'What the server stores'),
        h('p', { class: 'help' }, `Salt, KDF settings (${kdfLabel(v.record.kdf)}), the encrypted note and ${v.record.wraps.escrow ? 'three wraps' : 'two wraps'} of the vault key. No key, password or code — every value is ciphertext or public.`),
        h('pre', { class: 'listing', id: 'vt-record', tabindex: '0', role: 'region', 'aria-label': 'The server’s record for this vault' }, JSON.stringify(v.record, null, 2)),
      ),
      h('div', { class: 'both-sides' },
        h('h3', {}, 'What stays with you'),
        h('ul', { class: 'plain-list', role: 'list' },
          h('li', {}, `On this phone: the device key and its wrap (device key fingerprint ${await fingerprint(v.device.key)}).`),
          h('li', {}, 'On paper: the recovery code ', h('code', { 'data-field': 'code' }, groupCode(v.code)), '.'),
          h('li', {}, `With five trustees (${TRUSTEES.slice(0, 5).join(', ')}): one Shamir share each; any three rebuild the key.`),
          h('li', {}, 'In your head: the password.'),
        ),
      ),
      h('h3', {}, 'Open the vault every way'),
      h('div', { class: 'table-wrap', role: 'region', 'aria-label': 'Each recovery path and the key it rebuilt', tabindex: '0' },
        h('table', { class: 'compare-table', id: 'vt-paths' },
          h('caption', { class: 'sr-caption' }, 'Each path, what it takes, the fingerprint of the key it rebuilt, and whether that is the vault key'),
          h('thead', {}, h('tr', {}, ...['Path', 'You supply', 'Rebuilt key (fingerprint)', 'Same as the vault key?'].map((c) => h('th', { scope: 'col' }, c)))),
          h('tbody', {}, ...rows.map(({ r, fp, same }) => h('tr', { 'data-path': r.path, 'data-same': String(same) },
            h('th', { scope: 'row' }, PATH_LABEL[r.path][0]),
            h('td', {}, PATH_LABEL[r.path][1]),
            h('td', {}, h('code', {}, fp)),
            h('td', {}, same ? '✓ yes, and the note decrypts' : `✕ ${r.reason}`),
          ))),
        ),
      ),
      h('p', {}, 'The vault key’s own fingerprint: ', h('code', { 'data-field': 'vault-fp' }, vaultFp), '.'),
      all
        ? verdict('pass', `EVERY PATH OPENS THE SAME KEY — ${rows.length} different secrets, one vault key, and the note decrypts under each.`)
        : verdict('fail', 'A PATH DID NOT OPEN THE VAULT.'),
      rawData('vt-raw', 'The vault, its secrets and the server’s record as data', {
        record: v.record, password: pw.value, note: noteIn.value,
        vaultKey: toHex(v.vaultKey), deviceKey: toHex(v.device.key), deviceWrap: toHex(v.device.wrap),
        code: v.code, shares: v.shares.map((s) => ({ x: s.x, y: toHex(s.y) })), escrowKey: v.escrowKey ? toHex(v.escrowKey) : null,
        recovered: runs.map((r) => ({ path: r.path, key: r.key ? toHex(r.key) : null })),
      }),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', all ? 'every-path-opens' : 'path-failed');
  }
  run.addEventListener('click', () => void render());
  root.replaceChildren(
    panelIntro(
      'One key, five wraps',
      'An end-to-end-encrypted vault keeps your notes encrypted on your devices; the company that stores them sees only ciphertext. That is the promise. The hard part is the day you lose your phone: the key was on it. Recovery is a second way back to the key — and every second way in is also a door for someone else.',
      'The design used by deployed vaults is one random vault key, wrapped (encrypted) once per way back: under a key on your device, under your password, under a printed recovery code, split among trustees, and — in some designs — under a key the provider keeps. Each wrap below is real AES-256-GCM, and each path is run to rebuild the key.',
    ),
    h('fieldset', { class: 'controls' }, h('legend', {}, 'The vault'),
      control('vt-note', 'A note to keep secret', noteIn),
      control('vt-password', 'Vault password (an example — nothing leaves this page)', pw),
      control('vt-kdf', 'How the password becomes a key', selectWrap(kdf)),
      h('div', { class: 'check-control' }, escrow, h('label', { for: 'vt-escrow' }, 'The provider also keeps an escrow wrap (exhibit 06 shows what that costs)')),
      h('div', { class: 'action-row' }, run),
    ),
    out,
    note('info', 'Envelope KMS shows server-side key wrapping and rotation; WebAuthn shows passkey backup flags and account recovery. This lab is about getting the ', h('em', {}, 'data'), ' key back when the server must not hold it.'),
    threatModel({
      attacker: 'Here, nobody: this exhibit shows the design working. Exhibits 04–06 attack it.',
      access: 'The server stores the record shown; the device, the paper code and the trustees’ shares are elsewhere.',
      trusted: 'Your devices, AES-256-GCM, the KDF, HKDF and Shamir’s scheme, all implemented in this page.',
      success: 'Every path rebuilds exactly the vault key, checked byte for byte and by decrypting the note.',
      notShown: 'How shares reach trustees (they are handed over directly here) and how the server authenticates you before handing over a wrap.',
    }),
  );
  void render();
}
