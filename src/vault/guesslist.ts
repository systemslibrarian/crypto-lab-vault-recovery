/**
 * The attacker's guess list: 16 common base words × 16 common endings = 256 candidates, ranked
 * ending-first (every bare word, then every word + "1", …). Real crackers work the same way, a
 * wordlist plus mangling rules (Bonneau, IEEE S&P 2012, measures how skewed real choices are).
 * The list is invented for this lab; it is not taken from any breach.
 */
export const BASES = ['password', 'qwerty', 'dragon', 'monkey', 'letmein', 'sunshine', 'princess', 'football',
  'iloveyou', 'shadow', 'master', 'welcome', 'baseball', 'superman', 'trustno1', 'flower'] as const;
export const ENDINGS = ['', '1', '123', '!', '12', '2024', '1!', '01', '2025', '99', '#1', '007', '2026', '?', '69', '11'] as const;
export const GUESS_LIST: readonly string[] = ENDINGS.flatMap((e) => BASES.map((b) => `${b}${e}`));
