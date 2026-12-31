import { fingerprint, toHex } from '../vault/bytes';
import { runFixture, type EscrowSetting } from '../vault/fixture';
import { checkList } from './checks';
import { control, h, note, panelIntro, rawData, select, selectWrap, threatModel, verdict } from './dom';

export const NEGATIVE_CLAIM =
  'Wrapping the vault key on your devices keeps it from the server only for the wraps the server cannot open. With server-held escrow, a breach that reaches the escrow key opens the vault without a single guess — while every end-to-end check on this page passes.';

export function renderEscrowPanel(root: HTMLElement): void {
  const mode = select('es-mode', [
    ['on', 'Escrow wrap in the database, escrow key on the same servers'],
    ['custody', 'Escrow wrap in the database, escrow key in separate custody (modelled)'],
    ['off', 'No escrow (the provider deleted its keys)'],
  ], 'on');
  const SETTING: Record<string, EscrowSetting> = { on: 'same-servers', custody: 'separate', off: 'off' };
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'es-run' }, 'Build the vault, check it, then breach the provider');
  const out = h('div', { id: 'es-out', 'aria-live': 'polite' });

  async function render(): Promise<void> {
    run.setAttribute('disabled', '');
    out.setAttribute('aria-busy', 'true');
    const r = await runFixture(SETTING[mode.value]);
    out.removeAttribute('aria-busy');
    run.removeAttribute('disabled');
    const all = r.rows.every((x) => x.ok && x.enforced);
    const b = r.breach;
    const exposed = all && b.opened;
    out.replaceChildren(
      h('h3', {}, 'Every end-to-end check'),
      checkList('es-checks', r.rows, 'The end-to-end checks of this vault'),
      h('p', { class: 'help', 'data-field': 'scan-scope' }, 'The scan rows search the record for each secret in the forms this page prints (raw bytes, hex, text). They are a sanity check of this fixture — they would catch the page storing a secret by mistake — not a proof that the record reveals nothing: it holds wraps that a guess can test, as exhibit 05 shows.'),
      h('h3', {}, 'The breach'),
      h('p', { 'data-field': 'stolen' }, r.setting === 'same-servers'
        ? 'Stolen: the database (every wrap, the escrow wrap included) AND the escrow key, because it sat on the same servers. One breach was two compromises.'
        : r.setting === 'separate'
          ? 'Stolen: the database, escrow wrap included. Not stolen: the escrow key, kept in a custody this breach did not reach. Database theft and escrow-key compromise are separate events; this was only the first.'
          : 'Stolen: the database. There is no escrow wrap in it and no escrow key anywhere.'),
      h('p', { 'data-field': 'breach' }, b.route === 'escrow'
        ? `The stolen database holds the escrow wrap, and the provider’s escrow key sat on the same servers. One AES-GCM unwrap, ${b.guesses} guesses: the key it opens has fingerprint `
        : `${r.setting === 'separate' ? 'The escrow wrap is useless without its key, so' : 'No escrow wrap:'} the thief is left guessing the password. The first ${b.guesses} entries of the list, at 600,000 PBKDF2 iterations each, opened nothing; the password is 16 random characters. `,
        b.key ? h('code', {}, await fingerprint(b.key)) : '',
        b.key ? `; the vault key’s is ` : '', b.key ? h('code', {}, await fingerprint(r.vault.vaultKey)) : '', b.key ? '.' : ''),
      exposed
        ? verdict('alarm', 'EVERY CHECK PASSED — AND THE BREACH OPENED THE VAULT.')
        : all
          ? verdict('pass', 'EVERY CHECK PASSED — AND THE BREACH GOT CIPHERTEXT AND A GUESSING PROBLEM.')
          : verdict('fail', 'A CHECK FAILED.'),
      exposed
        ? h('div', { class: 'negative-claim', 'data-claim': 'negative' }, h('p', { class: 'negative-claim-title' }, 'What wrapping the key on your devices does NOT guarantee'), h('p', {}, NEGATIVE_CLAIM))
        : '',
      r.setting === 'separate' && !b.opened
        ? note('caveat', 'This holds only while the custody does. Whoever reaches the escrow key — an insider, a second breach, a compelled provider — opens this vault, and every other vault with an escrow wrap, with one unwrap each. Exhibit 05’s guard shows the same rule: the line is the hardware, not the cryptography.')
        : '',
      rawData('es-raw', 'The vault, the stolen data and the breach as data', {
        escrow: r.escrow, setting: r.setting, record: r.vault.record, vaultKey: toHex(r.vault.vaultKey),
        stolenEscrowKey: b.stolen.escrowKey ? toHex(b.stolen.escrowKey) : null,
        route: b.route, guesses: b.guesses, breachKey: b.key ? toHex(b.key) : null,
      }),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', exposed ? 'all-checks-passed-vault-opened' : all ? 'all-checks-passed-vault-closed' : 'failed');
  }
  run.addEventListener('click', () => void render());
  mode.addEventListener('change', () => out.replaceChildren());
  root.replaceChildren(
    panelIntro(
      'End to end, until escrow',
      'Some providers keep one more wrap of your vault key — under an escrow key of their own — so that they can help when everything else is lost. It is convenient, and it passes every check an end-to-end design is judged by: the server never sees your password, your recovery code or your key, and your data is ciphertext.',
      'Then the provider is breached. Run all three settings: escrow whose key sits on the breached servers; escrow whose key is kept elsewhere, so that the breach steals the wrap but not its key; and no escrow, as when Apple’s Advanced Data Protection deletes the service keys Apple could use and recovery is left to a recovery contact or recovery key.',
    ),
    h('fieldset', { class: 'controls' }, h('legend', {}, 'The provider’s design'),
      control('es-mode', 'Escrow', selectWrap(mode)),
      h('div', { class: 'action-row' }, run),
    ),
    out,
    threatModel({
      attacker: 'Whoever breaches the provider: an intruder, an insider, or anyone who can compel the provider.',
      access: 'The provider’s database, and whatever keys the provider keeps on the same systems.',
      trusted: 'Every primitive on the page, all working as designed.',
      success: 'The vault key, without the user.',
      notShown: 'Escrow keys kept in HSMs that a breach does not reach — then the HSM’s rules are the line (exhibit 05’s PIN guard), and they hold only as long as the hardware does.',
    }),
  );
}
