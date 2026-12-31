# Challenge: breach the vault provider

The Challenge tab and the Python kit run the same game. You have copied a vault provider's
database. One user's record holds that user's vault key wrapped (AES-256-GCM) under a key derived
from their password with PBKDF2-HMAC-SHA256 — and, in one exercise, also wrapped under an escrow
key the provider kept on the same servers. Recover the 32-byte vault key.

## Game contract

- **One game.** The page draws 117 random bytes with one `crypto.getRandomValues` call, the kit
  with one `secrets.token_bytes` call: byte 0 is the password's rank in the guess list (for listed
  passwords); bytes 1–12 make a random 12-character password from a 64-character alphabet (for
  random passwords); then the 16-byte salt, the 32-byte vault key, the 12-byte wrap nonce, the
  32-byte escrow key and the 12-byte escrow nonce.
- **Exercises.** `fast-kdf` (a listed password, 1,000 iterations), `slow-kdf` (a listed password,
  100,000 iterations), `random-password` (a random password, 1,000 iterations) and `escrow` (a
  random password, 100,000 iterations, and an escrow wrap whose key is in the breach).
- **The record.** `oracle.breach()` returns `kdf` (`name`, `iterations`, `salt`),
  `passwordWrap`, `escrow` (`None`, or `wrapped` and `key`), `guessList` (256 passwords: sixteen
  words × sixteen endings, ranked ending first) and `budget` (2^20 = 1,048,576).
- **A guess.** `oracle.guess(password)` costs the record's iteration count from the budget, runs
  PBKDF2-HMAC-SHA256 on the guess and opens the password wrap with AES-256-GCM; it returns the vault
  key or `None`. The budget stands in for the attacker's hardware.
- **Escrow.** `oracle.open_escrow(key)` opens the escrow wrap with a 32-byte key.
- **Answer.** 32 bytes. You win when they are the vault key.
- **Fail-closed.** An answer before `breach()`, a guess that is not a string of 1 to 64
  characters, a guess beyond the budget, escrow on a vault without it, a malformed key or answer,
  an exception or a time-out (4 seconds per game) stops the batch, and the batch gives no success
  rate.

The page wraps and unwraps for real with WebCrypto. The kit runs the same PBKDF2 with `hashlib`
and, having no AES in the standard library, checks a guess by comparing the derived key with the
record's. `python/fixtures/cases.json` pins the kit's PBKDF2 against keys the page derived and
replays eight of the page's own games through the kit's programs.

## Predictions derived before implementation

- `fast-kdf`: 2^20 / 1,000 = 1,048 guesses, more than the 256 entries. Whatever the rank, the
  worked program finds it. Success 1.
- `slow-kdf`: 2^20 / 100,000 = 10 guesses. The password is uniform over 256 entries, so the best
  program wins when its rank is 1 to 10: success 10/256 (about 3.9%). A hundred times the
  iterations divided the attacker's reach by a hundred; the listed password is still listed.
- `random-password`: 72 bits. No list contains it; any program's success is at most
  1,048 / 2^72. Success 0.
- `escrow`: the escrow wrap and its key are both in the breach. One unwrap, no guesses. Success 1.
- **Worked program** (open the escrow if present; otherwise guess down the list as far as the
  budget allows) reaches 1, 10/256, 0, 1. **Control** (SHA-256 of the likeliest password as the
  key) reaches 0 everywhere: the vault key is random and only wrapped under the password.

The unit suite pins the slow-kdf outcome per rank (ranks 0 and 9 win, 10 and 200 lose), plays both
programs through the real records, and the Python suite runs them through the separate-process
runner. The browser suite asserts 10 of 10 for `fast-kdf` and `escrow` and 0 of 10 for
`random-password`.

## Negative controls and interpretation

- A broken rule ends the run and is never counted as a loss.
- A win in `fast-kdf` or `slow-kdf` is not a break of PBKDF2: the KDF priced each guess as
  designed (RFC 8018). The password was on the list, which is what Bonneau's measurements of real
  passwords lead an attacker to expect.
- A win in `escrow` breaks nothing either: the escrow wrap opened under its own key. That is the
  lab's negative claim (exhibit 06).
- These results concern this game's budget, its list and PBKDF2 at these counts. Argon2id and
  other KDFs are timed in exhibit 02, not played here.

## Further reading

- **No escrow, in practice.** Apple, “Advanced Data Protection for iCloud,” Apple Platform Security guide. https://support.apple.com/guide/security/advanced-data-protection-for-icloud-sec973254c5f/web
- **Argon2.** Biryukov, Dinu, Khovratovich and Josefsson, “Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications,” RFC 9106, 2021. [doi:10.17487/RFC9106](https://doi.org/10.17487/RFC9106)
- **A 128-bit recovery secret.** 1Password, “About your Secret Key.” https://support.1password.com/secret-key-security/
- **HKDF.** Krawczyk and Eronen, “HMAC-based Extract-and-Expand Key Derivation Function (HKDF),” RFC 5869, 2010. [doi:10.17487/RFC5869](https://doi.org/10.17487/RFC5869)
- **Secret sharing.** Shamir, “How to Share a Secret,” Communications of the ACM, 1979. [doi:10.1145/359168.359176](https://doi.org/10.1145/359168.359176)
- **Short codes you compare.** Vaudenay, “Secure Communications over Insecure Channels Based on Short Authenticated Strings,” CRYPTO 2005. [doi:10.1007/11535218_19](https://doi.org/10.1007/11535218_19)
- **How guessable passwords are.** Bonneau, “The Science of Guessing: Analyzing an Anonymized Corpus of 70 Million Passwords,” IEEE S&P 2012. [doi:10.1109/SP.2012.49](https://doi.org/10.1109/SP.2012.49)
- **A guarded escrow.** Apple, “Escrow security for iCloud Keychain,” Apple Platform Security guide. https://support.apple.com/guide/security/escrow-security-for-icloud-keychain-sec3e341e75d/web
- **A PIN behind an enclave.** Signal, “Technology Preview for secure value recovery,” 2019. https://signal.org/blog/secure-value-recovery/
- **A key vault for backups.** WhatsApp, “Security of End-to-End Encrypted Backups,” 2021. https://www.whatsapp.com/security/WhatsApp_Security_Encrypted_Backups_Whitepaper.pdf
- **PBKDF2.** Kaliski and Rusch, “PKCS #5: Password-Based Cryptography Specification Version 2.1,” RFC 8018, 2017. [doi:10.17487/RFC8018](https://doi.org/10.17487/RFC8018)
- **The case against escrow.** Abelson et al., “Keys Under Doormats: Mandating Insecurity by Requiring Government Access to All Data and Communications,” Journal of Cybersecurity, 2015. [doi:10.1093/cybsec/tyv009](https://doi.org/10.1093/cybsec/tyv009)
