import {
  readingEntries,
  withReadingNotes,
  type ReadingData,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';
import readingList from './reading.json';

/** One record of src/reading.json, the page's Further reading list. That list is written into
 * index.html and README.md by scripts/reading-sync.mjs (npm run reading:write). */
export interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  readonly catalogId: string | null;
  readonly checkedUtc: string;
  readonly officialSource?: string;
  readonly linkLabel?: string;
  readonly noDoiReason?: string;
  readonly note: string;
}

export const READING_LIST: readonly ReadingRecord[] = readingList;

/** The Scope & sources panel and the Challenge card also point at papers from inside their own
 * panels. They name each paper by its DOI (or official source) in the Further reading list, with
 * the short name the card's links show. */

const ADP = 'https://support.apple.com/guide/security/advanced-data-protection-for-icloud-sec973254c5f/web';
const RFC8018 = '10.17487/RFC8018';
const RFC9106 = '10.17487/RFC9106';
const ONEPW = 'https://support.1password.com/secret-key-security/';
const RFC5869 = '10.17487/RFC5869';
const SHAMIR = '10.1145/359168.359176';
const VAUDENAY = '10.1007/11535218_19';
const BONNEAU = '10.1109/SP.2012.49';
const APPLE_ESCROW = 'https://support.apple.com/guide/security/escrow-security-for-icloud-keychain-sec3e341e75d/web';
const SIGNAL = 'https://signal.org/blog/secure-value-recovery/';
const WHATSAPP = 'https://www.whatsapp.com/security/WhatsApp_Security_Encrypted_Backups_Whitepaper.pdf';
const DOORMATS = '10.1093/cybsec/tyv009';
const SHORT_NAMES: Readonly<Record<string, string>> = {
  [ADP]: 'Apple, Advanced Data Protection',
  [RFC8018]: 'RFC 8018 (PBKDF2)',
  [RFC9106]: 'RFC 9106 (Argon2)',
  [ONEPW]: '1Password, About your Secret Key',
  [RFC5869]: 'RFC 5869 (HKDF)',
  [SHAMIR]: 'Shamir (CACM 1979)',
  [VAUDENAY]: 'Vaudenay (CRYPTO 2005)',
  [BONNEAU]: 'Bonneau (IEEE S&P 2012)',
  [APPLE_ESCROW]: 'Apple, Escrow security for iCloud Keychain',
  [SIGNAL]: 'Signal, secure value recovery (2019)',
  [WHATSAPP]: 'WhatsApp, encrypted backups (2021)',
  [DOORMATS]: 'Abelson et al. (J. Cybersecurity 2015)',
};

const keyOf = (record: ReadingRecord): string => record.doi ?? record.officialSource ?? '';

function paperFromList(key: string): ReadingPaper {
  const record = READING_LIST.find((entry) => keyOf(entry) === key);
  const short = SHORT_NAMES[key];
  if (!record || !short) throw new Error(`An exhibit cites ${key}, which is not in src/reading.json.`);
  return {
    ...(record.doi ? { doi: record.doi } : { url: record.officialSource }),
    cite: record.citation.replace(/\.$/, ''),
    short,
    library: record.catalogId ?? key,
    checkedUtc: record.checkedUtc,
  };
}

/** Exhibit id (an element id on the page) to the Further reading entries its panel cites, with the
 * panel's own sentence. The same sentences, each after its exhibit label, make up those entries'
 * notes in src/reading.json. */
export const EXHIBIT_NOTES = {
  'panel-vault': [
    { paper: ADP, why: 'A deployed design built from the same parts: with Advanced Data Protection on, the device has Apple delete the service keys it could use, and recovery must go through a recovery contact or a recovery key the user keeps.' },
  ],
  'panel-kdf': [
    { paper: RFC8018, why: 'PBKDF2 (section 5.2): the password and salt go through an HMAC iterated c times. The iteration count is the knob this exhibit times; RFC 7914 section 11 supplies the PBKDF2-HMAC-SHA256 vectors the page checks.' },
    { paper: RFC9106, why: 'Argon2id, memory-hard: each guess must fill and revisit m kibibytes of memory, which raises the cost of the parallel hardware an attacker would use. Section 5.3 gives the test vector the page checks.' },
  ],
  'panel-recovery': [
    { paper: ONEPW, why: 'A recovery secret with 128 bits of entropy that the provider never receives: the same size as this exhibit’s recovery code, and the reason a breach of the provider leaves nothing guessable.' },
    { paper: RFC5869, why: 'HKDF turns the code’s 128 random bits into the key that wraps the vault key. A high-entropy input needs extraction and expansion, not a slow KDF; test case A.1 is checked in exhibit 02.' },
    { paper: SHAMIR, why: 'The threshold scheme behind the trustees: a secret is the constant term of a random polynomial of degree k − 1, any k values fix it, and fewer leave every value possible.' },
  ],
  'panel-device': [
    { paper: VAUDENAY, why: 'Short authenticated strings: two devices compare a few digits over a channel the attacker cannot change (your eyes), with a commitment sent first so that a relay cannot search for codes that collide. Vaudenay’s protocol commits to random strings and compares their XOR; this lab borrows the commit-first idea for a simpler hash construction and claims no proof from his theorem.' },
    { paper: RFC5869, why: 'The transfer key is HKDF of the ECDH shared secret, salted with both public keys so that it is bound to the keys the two codes were computed from.' },
  ],
  'panel-breach': [
    { paper: BONNEAU, why: 'Measures how guessable real passwords are, from 70 million of them: the skew that makes an attacker’s ranked list find many users in few guesses, which is what the dictionary attack here exploits.' },
    { paper: APPLE_ESCROW, why: 'Escrow records guarded by clusters of HSMs that allow 10 attempts and then destroy the record: the rule the PIN guard models, and why a short code can be safe only behind such a guard.' },
    { paper: SIGNAL, why: 'Stretches a PIN with Argon2 and relies on an SGX enclave to cap guesses, saying plainly that without it an attacker with access to the service could run an offline brute-force attack.' },
    { paper: WHATSAPP, why: 'Backup keys held in an HSM-based Backup Key Vault behind a user password, with a 64-digit key offered instead: a guarded short secret beside a long random one, the two cases of this exhibit.' },
  ],
  'panel-escrow': [
    { paper: DOORMATS, why: 'Argues that giving a third party access to keys adds a target that can be breached or abused, whatever the rest of the design does: this exhibit’s lesson, run on one vault.' },
    { paper: ADP, why: 'The other setting of this exhibit: when the provider deletes its own keys, a breach of the provider leaves only offline guessing against the user’s own wraps.' },
  ],
  challenge: [
    { paper: RFC8018, why: 'The KDF the game’s records use: each guess costs the iteration count, and the budget is counted in those iterations.' },
    { paper: BONNEAU, why: 'Why a ranked guess list is the attacker’s best order: real password choices are far from uniform, so the likeliest entries come first.' },
  ],
} as const;

/** The exhibit names that head each note in the Further reading list. */
export const EXHIBIT_LABELS: Readonly<Record<keyof typeof EXHIBIT_NOTES, string>> = {
  'panel-vault': 'One key, five wraps',
  'panel-kdf': 'What a guess costs',
  'panel-recovery': 'Codes and trustees',
  'panel-device': 'The lost-device ceremony',
  'panel-breach': 'The server is breached',
  'panel-escrow': 'End to end, until escrow',
  challenge: 'Challenge',
};

const EXHIBIT_READING: ReadingData = {
  papers: Object.fromEntries(Object.keys(SHORT_NAMES).map((key) => [key, paperFromList(key)])),
  exhibits: EXHIBIT_NOTES,
  labels: EXHIBIT_LABELS,
};

export function withReading(id: keyof typeof EXHIBIT_NOTES, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(EXHIBIT_READING, id, card);
}

/** The papers the exhibits cite, each with its exhibit notes. */
export function readingSources() {
  return readingEntries(EXHIBIT_READING);
}
