/** The verifier's checks, as a list: enforced ones as pass/fail; switched-off ones marked as not made. */
import type { CheckRow } from '../vault/fixture';
import { checkRow, h } from './dom';

export function checkList(id: string, rows: readonly CheckRow[], label = 'The verifier’s checks'): HTMLElement {
  return h(
    'ul',
    { class: 'check-list', id, role: 'list', 'aria-label': label },
    ...rows.map((c) =>
      c.enforced
        ? checkRow(c.ok, c.text, c.key)
        : h(
            'li',
            { class: 'check check-off', 'data-check': c.key, 'data-ok': String(c.ok), 'data-enforced': 'false' },
            h('span', { class: 'check-icon', 'aria-hidden': 'true' }, '–'),
            h('span', {}, `Not checked (switched off): ${c.text}`),
          ),
    ),
  );
}
