# Vault Recovery

**Recovery codes · trustees · escrow · the lost-device ceremony · offline guessing**

Browser-based end-to-end-encrypted vault recovery — device key, password (PBKDF2 or Argon2id), 128-bit recovery code, k-of-n trustee shares and server escrow side by side, with a verified lost-device ceremony, a real offline dictionary attack on the stolen database and the one wrap that hands a breach the key.

## What It Is

An end-to-end-encrypted vault keeps your data encrypted under a key that only your devices hold, so the provider stores nothing but ciphertext. The hard day is the one you lose your phone: the key was on it. Every deployed design therefore adds ways back — a password, a printed recovery code, trusted contacts, or a copy of the key the provider keeps — and every way back is also a way in.

This lab builds one vault and wraps its single random 256-bit vault key five ways: under a **device key** (AES-256-GCM); under a **password** through **PBKDF2-HMAC-SHA256** (RFC 8018) or **Argon2id** (RFC 9106); under a **128-bit recovery code** through **HKDF-SHA256** (RFC 5869); split into **k-of-n Shamir shares** over GF(2^8) for trustees (Shamir 1979); and, optionally, under a provider-held **escrow key**. It then runs every recovery path, enrolls a new phone through an **ECDH P-256** transfer verified with two **six-digit codes** after a commitment (the commit-first idea is Vaudenay's, 2005; the construction here is a simpler hash variant and claims no proof), and breaches the provider: a real dictionary attack on the stolen password wrap, the cost of every other wrap, and a four-digit PIN behind a modelled ten-guess counter.

Real: every AES-GCM wrap and unwrap, PBKDF2, HKDF and ECDH (WebCrypto), Argon2id (`@noble/hashes`, the version pinned in `package.json`), Shamir sharing and interpolation, the commitment and codes, the dictionary search and the PIN search, all checked against published vectors where they exist. Modelled: the phones, the server (three fixed relays: honest, key-swapping, and one that opens a key other than the one it committed to), the trustees (shares are handed over directly; nobody authenticates who asks or who answers), the escrow key's separate custody, and the PIN guard (a state machine in this page, not hardware). **Not production software — a teaching demo.**

The security model: the provider is trusted to store and relay, not to read. The exhibits show which recovery paths keep that promise when the provider is breached, and which do not.

## Exhibits

1. **One key, five wraps** — write a note and a password; see exactly what the server stores (salt, KDF settings, ciphertext, wraps); open the vault by device, password, recovery code, three of five trustees and escrow, each compared byte for byte with the vault key.
2. **What a guess costs** — six published known-answer tests run on the page (PBKDF2 ×2, Argon2id, HKDF, AES-256-GCM, ECDH P-256); one password guess timed under PBKDF2 at 1,000, 100,000 and 600,000 iterations and Argon2id at 19 MiB; a password one character off refused by the GCM tag.
3. **Codes and trustees** — type a 26-character recovery code back (a typo, a wrong length or an impossible last character each refused by name); choose k, n and which trustees answer: the recovery policy refuses fewer than k distinct, well-formed shares before interpolating anything, k shares rebuild the key, a damaged share is caught as inconsistent when more than k answer (and only by the GCM tag at exactly k); a separate math aside shows k − 1 shares leave all 256 values of a key byte possible.
4. **The lost-device ceremony** — old phone present: commitment, public keys, two six-digit codes; an honest server, one that swaps keys and makes the codes differ (send anyway — an override, not an authentication — and it has the key), or one that opens a different key from the one it committed to and is refused by the new phone. Every session is single-use: a decision retires it. Old phone lost: recover by code, then rotate — or only remove the device, and watch the lost phone still open the vault; either way it keeps the copy it already held.
5. **The server is breached** — the stolen record; a real dictionary attack on the password wrap over a 256-entry guess list under the KDF you choose; the cost of the code, trustee, device and escrow paths; a PIN behind a ten-guess guard, then the same record searched offline.
6. **End to end, until escrow** — the negative claim: every end-to-end check passes and a breach still opens the vault with no guess. A second setting keeps the escrow key in separate custody: the database theft then steals the escrow wrap and cannot open it — the custody, not the cryptography, is the line.
7. **Challenge** — `def recover(oracle) -> bytes:` in Python: recover a vault key from a stolen database within a budget of PBKDF2 iterations.

## When to Use It

- To see why a vault needs recovery at all, and that each recovery path is a separately attackable wrap of the same key.
- To feel what a KDF's work factor buys (a constant factor per guess) and what it does not (a listed password is still listed).
- To see why a 128-bit recovery code needs no slow KDF, and why a four-digit PIN cannot be saved by one.
- To practise the lost-device ceremony: compare codes before sending, and rotate rather than only revoke.
- **Do NOT** use this code to protect anything. **Do NOT** read "end-to-end encrypted" as "safe from a provider breach" when the provider holds an escrow key: exhibit 06.

## Live Demo

https://systemslibrarian.github.io/crypto-lab-vault-recovery/

Create a vault and open it five ways, time a password guess on your device, mistype a recovery code, drop trustees below the threshold, run a key transfer through a server that swaps keys, breach the provider, and write a Python attacker against stolen records.

## What Can Go Wrong

- A password wrap on the server turns a breach into an offline guessing attack with no limit on tries; the KDF sets the price of each guess, and a password near the top of every list is found anyway.
- A short PIN is safe only while the hardware counting its guesses holds; a stolen guarded record falls to a search of at most 10,000 tries.
- A provider that keeps an escrow key where a breach can reach it hands the attacker every vault, with every end-to-end check still passing.
- Confirming a new-device transfer without comparing the codes lets the relay keep a copy of the key; a relay that could choose its keys after seeing the honest ones could search for matching codes, which is why the old device commits first. Even so, a dishonest relay has one chance in a million per session, and every retry is another chance: codes that differ are an alarm, not a reason to try again.
- Shamir's scheme rebuilds a key from any k values; it does not authenticate who asks the trustees, whether an answer came from the trustee, or who may recover. Those are separate mechanisms.
- Removing a lost device from the account does not take back the vault key it already holds; only rotating the vault key does, and only for what is stored afterwards — the ciphertext the lost device already copied stays readable to it.

## Real-World Usage

Only what each cited source states (all checked 31 December 2026):

- Apple's iCloud Keychain escrow is guarded by clusters of HSMs that allow 10 attempts and destroy the record after the tenth failure ("Escrow security for iCloud Keychain"). With Advanced Data Protection on, Apple deletes the service keys it could use and recovery requires a recovery contact or recovery key ("Advanced Data Protection for iCloud").
- 1Password's Secret Key has 128 bits of entropy, is combined with the account password, and is never sent to 1Password ("About your Secret Key").
- Signal's secure value recovery (19 December 2019) stretches a PIN with Argon2 and uses an SGX enclave to cap guesses, noting that without it an attacker with access to the service could run an offline brute-force attack.
- WhatsApp's end-to-end encrypted backups (whitepaper version 1, 10 September 2021) keep per-user keys in an HSM-based Backup Key Vault behind a user password, or let the user keep a 64-digit key instead.

## How to Run Locally

```bash
npm ci
npm run dev          # http://localhost:5173/crypto-lab-vault-recovery/
npm test             # unit tests (Vitest)
npm run test:e2e:all # accessibility gate + claims suite (Playwright, builds first)
npm run test:python  # native Python kit and shared fixtures
npm run test:mutations
npm run test:student-mutations
```

## Build & Verify

- **Unit tests (Vitest): 38 tests in 5 files** — the six published vectors (RFC 7914 §11 PBKDF2-HMAC-SHA256 ×2, both longer than one SHA-256 block; RFC 9106 §5.3 Argon2id; RFC 5869 A.1 HKDF; GCM specification test case 15, a four-block AES-256-GCM plaintext; RFC 5903 §8.1 ECDH P-256); recovery-code encodings, strict parsing and the HKDF KEK against values computed by a separate script; GF(2^8) against FIPS 197 §4.2 and a second multiplication; Shamir's worked example, any k of n and the 256 candidates left by k − 1; every recovery path and every named refusal; rotation; the six-digit code and commitment for RFC 5903's keys; honest and swapping relays; the ceremony's fail-closed paths (commitment mismatch, no explicit confirmation, session retirement); the trustee policy (k − 1, duplicate, malformed and inconsistent shares); the dictionary attack's rank; the PIN guard and the offline PIN search; the Challenge game, its predictions per rank, its fail-closed paths and its shared fixtures; the randomness default; the reading list.
- **Native Python kit: 14 tests** — the page's WebCrypto PBKDF2 keys rederived with `hashlib`, the guess list, eight of the page's games replayed call by call through the kit's programs, the worked program and control, an oracle that offers `breach`, `guess` and `open_escrow` and nothing else in a separate process, caught misuse, answers sent as on the page, async programs, exit, the 4-second limit and the `run_game.py` command. Passes on Python 3.13 and 3.14.
- **Claims suite (Playwright): 26 tests** — eleven displayed-claim tests that re-derive the page from the evidence each exhibit publishes (every wrap reopened with node:crypto PBKDF2, HKDF and AES-256-GCM; recovery codes decoded and Shamir shares re-interpolated with code written in the test, including the trustee policy's refusals and a damaged share; the KAT rows against their published values; the six-digit codes and commitments recomputed from the printed public keys, a commitment mismatch and single-use sessions; rotation and the lost phone's old copy re-checked; the escrow key in separate custody; the cracked password's rank from the guess-list rule; the PIN search; the negative-claim fixture), the reading section, and fourteen Challenge tests (identity, exact runs 1, 0, 1, fail-closed paths, lifecycle, sharing and accessibility states).
- **Accessibility gate (Playwright + axe-core): 4 tests** — dark and light, 1280px and 380px, every exhibit driven through its error and warning states, zero WCAG 2.1 A/AA violations, plus the gate's own contrast, non-text-contrast, control-name, reflow and focus oracles.
- **Maintenance (node --test): 20 tests** — 12 deploy-pipeline and hygiene controls, 2 publish-request checks and 6 runner-pin checks.
- **Mutations (§4.1c): 26 of 26 killed** by `scripts/mutate.mjs` (record in `mutations/observed.json`) and **12 of 12** by `mutations/check-student-challenge.mjs` (record in `docs/evidence/student-challenge-mutations.json`). Each is a concrete patch to the source that must build, must change the bundle, and must fail its named test.
- **Size budget:** initial JS about 30 kB gzip of 35; the Challenge loads separately on first use.

## Outside review

The 31 December 2026 review findings (V1–V3), what was changed for each and why, are in [`docs/review-2026-12-31.md`](docs/review-2026-12-31.md).

## Claim-to-evidence table

See [`claims.md`](claims.md): every claim the page makes, whether it is computed or modelled, the test that pins it, its source and the limit on reading it.

## Negative claim

> Wrapping the vault key on your devices keeps it from the server only for the wraps the server cannot open. With server-held escrow, a breach that reaches the escrow key opens the vault without a single guess — while every end-to-end check on this page passes.

Exhibit 06 reaches that state from the page: ten enforced checks pass (the record holds no vault key, password, code or device key; the note refuses a random key; the device, password, recovery-code and trustee paths each open exactly the vault key; the escrow wrap opens as designed), and the breach opens the vault in one unwrap. `e2e/claims.spec.ts` asserts all three parts of §4.1d, and two source mutations prove the test bites.

## Encodings

- Text (passwords, the note, labels) is UTF-8.
- A wrap is nonce (12 bytes) ‖ AES-256-GCM ciphertext ‖ tag (16 bytes), with associated data `vault-recovery <path>-wrap v1` for path `note`, `device`, `password`, `code`, `escrow`, `transfer` or `pin`.
- Password KEK: PBKDF2-HMAC-SHA256(password, 16-byte salt, c, 32) or Argon2id(password, salt, t, m, p, 32).
- Recovery code: 16 random bytes as 26 Crockford base32 characters (two zero padding bits); KEK = HKDF-SHA256(ikm = the 16 bytes, salt = the vault salt, info = `vault-recovery recovery-code v1`, 32).
- Trustee shares: byte-wise Shamir over GF(2^8) with x^8 + x^4 + x^3 + x + 1; share i is the value at x = i.
- Device transfer (one single-use session per attempt; the new device aborts if SHA-256 of the opened key is not the commitment): commitment SHA-256(E_pub); code = first 4 bytes of SHA-256(`vault-recovery sas v1` ‖ E_pub ‖ N_pub), big-endian, mod 10^6; transfer key HKDF-SHA256(ECDH x-coordinate, salt = E_pub ‖ N_pub, info = `vault-recovery transfer v1`); public keys uncompressed P-256 (65 bytes).
- Fingerprints shown on the page: the first 8 bytes of SHA-256(key).

## Non-goals

Real HSMs or enclaves (the escrow key's separate custody is modelled), SRP or OPAQUE login to the escrow, authenticated delivery of trustee shares and authorization of who may recover, a proof for the six-digit-code ceremony, WebAuthn passkey flows (see WebAuthn), KMS key hierarchies and AES Key Wrap (see Envelope KMS), networks, storage and persistence.

## Further Reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **No escrow, in practice.** Apple, “Advanced Data Protection for iCloud,” Apple Platform Security guide. [support.apple.com — Advanced Data Protection for iCloud](https://support.apple.com/guide/security/advanced-data-protection-for-icloud-sec973254c5f/web). One key, five wraps: A deployed design built from the same parts: with Advanced Data Protection on, the device has Apple delete the service keys it could use, and recovery must go through a recovery contact or a recovery key the user keeps. End to end, until escrow: The other setting of this exhibit: when the provider deletes its own keys, a breach of the provider leaves only offline guessing against the user’s own wraps.
- **PBKDF2.** B. Kaliski and A. Rusch, “PKCS #5: Password-Based Cryptography Specification Version 2.1,” RFC 8018, January 2017. [doi:10.17487/RFC8018](https://doi.org/10.17487/RFC8018). What a guess costs: PBKDF2 (section 5.2): the password and salt go through an HMAC iterated c times. The iteration count is the knob this exhibit times; RFC 7914 section 11 supplies the PBKDF2-HMAC-SHA256 vectors the page checks. Challenge: The KDF the game’s records use: each guess costs the iteration count, and the budget is counted in those iterations.
- **Argon2.** A. Biryukov, D. Dinu, D. Khovratovich and S. Josefsson, “Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications,” RFC 9106, September 2021. [doi:10.17487/RFC9106](https://doi.org/10.17487/RFC9106). What a guess costs: Argon2id, memory-hard: each guess must fill and revisit m kibibytes of memory, which raises the cost of the parallel hardware an attacker would use. Section 5.3 gives the test vector the page checks.
- **A 128-bit recovery secret.** 1Password, “About your Secret Key,” 1Password Support. [support.1password.com — About your Secret Key](https://support.1password.com/secret-key-security/). Codes and trustees: A recovery secret with 128 bits of entropy that the provider never receives: the same size as this exhibit’s recovery code, and the reason a breach of the provider leaves nothing guessable.
- **HKDF.** H. Krawczyk and P. Eronen, “HMAC-based Extract-and-Expand Key Derivation Function (HKDF),” RFC 5869, May 2010. [doi:10.17487/RFC5869](https://doi.org/10.17487/RFC5869). Codes and trustees: HKDF turns the code’s 128 random bits into the key that wraps the vault key. A high-entropy input needs extraction and expansion, not a slow KDF; test case A.1 is checked in exhibit 02. The lost-device ceremony: The transfer key is HKDF of the ECDH shared secret, salted with both public keys so that it is bound to the keys the two codes were computed from.
- **Secret sharing.** Adi Shamir, “How to Share a Secret,” Communications of the ACM 22(11), 1979, pp. 612–613. [doi:10.1145/359168.359176](https://doi.org/10.1145/359168.359176). Codes and trustees: The threshold scheme behind the trustees: a secret is the constant term of a random polynomial of degree k − 1, any k values fix it, and fewer leave every value possible.
- **Short codes you compare.** Serge Vaudenay, “Secure Communications over Insecure Channels Based on Short Authenticated Strings,” CRYPTO 2005, LNCS 3621, pp. 309–326. [doi:10.1007/11535218_19](https://doi.org/10.1007/11535218_19). The lost-device ceremony: Short authenticated strings: two devices compare a few digits over a channel the attacker cannot change (your eyes), with a commitment sent first so that a relay cannot search for codes that collide. Vaudenay’s protocol commits to random strings and compares their XOR; this lab borrows the commit-first idea for a simpler hash construction and claims no proof from his theorem.
- **How guessable passwords are.** Joseph Bonneau, “The Science of Guessing: Analyzing an Anonymized Corpus of 70 Million Passwords,” IEEE Symposium on Security and Privacy 2012, pp. 538–552. [doi:10.1109/SP.2012.49](https://doi.org/10.1109/SP.2012.49). The server is breached: Measures how guessable real passwords are, from 70 million of them: the skew that makes an attacker’s ranked list find many users in few guesses, which is what the dictionary attack here exploits. Challenge: Why a ranked guess list is the attacker’s best order: real password choices are far from uniform, so the likeliest entries come first.
- **A guarded escrow.** Apple, “Escrow security for iCloud Keychain,” Apple Platform Security guide. [support.apple.com — Escrow security for iCloud Keychain](https://support.apple.com/guide/security/escrow-security-for-icloud-keychain-sec3e341e75d/web). The server is breached: Escrow records guarded by clusters of HSMs that allow 10 attempts and then destroy the record: the rule the PIN guard models, and why a short code can be safe only behind such a guard.
- **A PIN behind an enclave.** Signal, “Technology Preview for secure value recovery,” Signal blog, 19 December 2019. [signal.org — Technology Preview for secure value recovery](https://signal.org/blog/secure-value-recovery/). The server is breached: Stretches a PIN with Argon2 and relies on an SGX enclave to cap guesses, saying plainly that without it an attacker with access to the service could run an offline brute-force attack.
- **A key vault for backups.** WhatsApp, “Security of End-to-End Encrypted Backups,” whitepaper, version 1, 10 September 2021. [whatsapp.com — encrypted backups whitepaper](https://www.whatsapp.com/security/WhatsApp_Security_Encrypted_Backups_Whitepaper.pdf). The server is breached: Backup keys held in an HSM-based Backup Key Vault behind a user password, with a 64-digit key offered instead: a guarded short secret beside a long random one, the two cases of this exhibit.
- **The case against escrow.** Harold Abelson, Ross Anderson, Steven M. Bellovin, Josh Benaloh, Matt Blaze, Whitfield Diffie, John Gilmore, Matthew Green, Susan Landau, Peter G. Neumann, Ronald L. Rivest, Jeffrey I. Schiller, Bruce Schneier, Michael A. Specter and Daniel J. Weitzner, “Keys Under Doormats: Mandating Insecurity by Requiring Government Access to All Data and Communications,” Journal of Cybersecurity 1(1), 2015, article tyv009. [doi:10.1093/cybsec/tyv009](https://doi.org/10.1093/cybsec/tyv009). End to end, until escrow: Argues that giving a third party access to keys adds a target that can be breached or abused, whatever the rest of the design does: this exhibit’s lesson, run on one vault.

<!-- END GENERATED FURTHER READING -->

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Envelope KMS](https://systemslibrarian.github.io/crypto-lab-envelope-kms/)
- [WebAuthn](https://systemslibrarian.github.io/crypto-lab-webauthn/)
- [KDF Arena](https://systemslibrarian.github.io/crypto-lab-kdf-arena/)
- [Shamir Gate](https://systemslibrarian.github.io/crypto-lab-shamir-gate/)
- [OPAQUE Gate](https://systemslibrarian.github.io/crypto-lab-opaque-gate/)
- [Bcrypt Forge](https://systemslibrarian.github.io/crypto-lab-bcrypt-forge/)

<!-- END GENERATED RELATED DEMOS -->

## Challenge and Python kit

The Challenge is Python-only and runs in a worker with a 4-second limit per game. Download `vault-recovery-python-kit.zip` from the panel for `oracle.py`, `run_game.py`, the starter, worked solutions, shared fixtures and native tests. The contract and derivations are in [`docs/attack-challenge.md`](docs/attack-challenge.md).

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
