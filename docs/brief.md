# Build brief — crypto-lab-vault-recovery

Written 31 December 2026, before the build, by the session that built the lab. No brief for this
lab existed in the 2026-11-23 brief set. It was written from the owner's roadmap line
**"Vault Recovery, including the lost-device ceremony"**: *"Account recovery as part of the
protocol: recovery codes, trustees, escrow, new devices, offline attack after a server breach."*
The shape follows the 2026-11-23 briefs (for example `crypto-lab-storage-audit-brief.md`).
`_MASTER-TEMPLATE.md` (catalog repo, `audits/`) is the binding spec for build, teach, look,
accessibility, README and deploy; this brief supplies only the lab-specific facts.

---

## PRE-FLIGHT (what was checked, and what was found)

1. **Name.** `systemslibrarian/crypto-lab-vault-recovery` existed as an empty repository. No card
   titled "Vault Recovery" is in the hub `CATALOG.md` or `corpus/labs.jsonl` (checked 2026-12-31).
2. **Neighbours read in the hub corpus (2026-12-31), so as not to re-teach them:**
   - `crypto-lab-envelope-kms` teaches server-side key management: AES Key Wrap (RFC 3394/5649),
     DEK/KEK envelopes, KEK rotation states, a PKCS #11-style key-handle explorer and a
     hash-chained audit log. This lab does **not** re-teach key wrapping as a primitive. Its wraps
     are AES-256-GCM under keys that come from *user-held* recovery material, and the subject is who
     can open them after a device is lost or the server is breached.
   - `crypto-lab-webauthn` checks the WebAuthn Level 3 BE/BS backup flags and has a synthetic
     *account*-recovery exercise (revoking passkeys, logging out sessions, removing recovery
     routes). That is authentication recovery. This lab is *data-key* recovery for an end-to-end
     encrypted vault: getting the decryption key back, which no login reset can do.
   - Related, not overlapping: `crypto-lab-kdf-arena` (races KDFs), `crypto-lab-bcrypt-forge`
     (password hashing after a breach), `crypto-lab-shamir-gate` (Shamir's scheme over GF(p)),
     `crypto-lab-opaque-gate` (aPAKE). This lab uses a KDF, Shamir sharing and a breach, but the
     lesson is the recovery architecture: which wrap an attacker holding the server can open, and
     at what cost.
3. **Port.** 4769, assigned by the coordinating session for this build (pinning it in the catalog's
   `tools/playwright-ports.json` is the catalog session's step). Never 4173.
4. **Accent.** `#e6a4c8` (orchid) on the dark theme, `#a3437a` for the light audit palette. Checked
   against every hex accent in the hub corpus on 2026-12-31: the nearest are `#e495a0` (PUF Gate,
   redder) and `#e881f8` (more violet). Contrast: `#e6a4c8` is 9.3:1 against the top bar `#0b1512`
   and 8.9:1 under its ink `#2e0a1f`; `#a3437a` is 3.2:1 against the bar and carries white text at
   5.8:1.

---

## NEW DEMO BRIEF

- Repo name:         crypto-lab-vault-recovery
- Short name (H1):   Vault Recovery
- Subtitle:          Recovery codes · trustees · escrow · the lost-device ceremony · offline guessing
- One-liner:         An end-to-end-encrypted vault whose one key is wrapped five ways — a device key, a password through PBKDF2 or Argon2id, a 128-bit recovery code through HKDF, k-of-n Shamir shares for trustees, and optional server-held escrow — with each recovery path run for real, a new device enrolled by a verified key transfer, and the offline attack an attacker holding the server's database can mount on each wrap.
- Concept to teach:  Recovery is a second way in, so it is part of the protocol's security. Every wrap of the vault key is a door; after a server breach the attacker can try every door it holds offline. A device wrap or trustee shares give it nothing to try, a 128-bit recovery code gives it 2^128 tries, a password gives it a dictionary whose cost is set by the KDF, and server-held escrow gives it the key.
- Primitives/spec:   AES-256-GCM (WebCrypto; GCM spec test case 15), PBKDF2-HMAC-SHA256 (RFC 8018; RFC 7914 §11 vectors), Argon2id (RFC 9106 §5.3 vector; `@noble/hashes`, version pinned in `package.json`), HKDF-SHA256 (RFC 5869 A.1), ECDH P-256 (WebCrypto; RFC 5903 §8.1 vector), Shamir secret sharing over GF(2^8) (Shamir 1979; field from FIPS 197), short authentication strings with a commitment (Vaudenay 2005).
- Level:             intermediate
- Accent (--accent): #e6a4c8 (light audit palette #a3437a)
- Favicon emoji:     🗝️
- In scope:          see SCOPE
- Non-goals:         see SCOPE

GitHub "About" line: Browser-based end-to-end-encrypted vault recovery — device key, password (PBKDF2 or Argon2id), 128-bit recovery code, k-of-n trustee shares and server escrow side by side, with a verified lost-device ceremony, a real offline dictionary attack on the stolen database and the one wrap that hands a breach the key.

---

## FACTS (tests are written from these, not from the code)

1. **One vault key, many wraps.** The vault's data is AES-256-GCM under a random 256-bit vault key.
   Each recovery path stores the vault key encrypted ("wrapped") under a different key-encryption key
   (KEK). Any one KEK opens the vault. (Pattern used by the deployed designs below; the specific
   formats here are this lab's own.)
2. **Password wrap.** KEK = PBKDF2-HMAC-SHA256(password, 16-byte salt, c, 32) (RFC 8018 §5.2) or
   Argon2id(password, salt, t, m, p, 32) (RFC 9106). The server stores salt and parameters. A
   password guess costs one KDF evaluation; the AES-GCM tag tells the guesser when it is right.
3. **Recovery code.** 16 random bytes shown as 26 Crockford base32 characters (130 bits, the last two
   must be zero). KEK = HKDF-SHA256(ikm = the 16 bytes, salt = vault salt, info = "vault-recovery
   recovery-code v1", 32). 1Password's Secret Key is likewise 128 bits of entropy ("About your Secret
   Key"); WhatsApp offers a 64-digit key instead of a password (2021 whitepaper).
4. **Trustees.** The vault key is split byte-wise with Shamir's scheme over GF(2^8) (polynomial
   x^8 + x^4 + x^3 + x + 1, FIPS 197 §4.2): a random polynomial of degree k − 1 per byte, share i is its
   value at x = i. Any k shares interpolate the key at x = 0; k − 1 shares are consistent with every
   possible key byte (Shamir 1979).
5. **Escrow.** Apple's iCloud Keychain escrow is guarded by HSM clusters that "allow only 10 attempts"
   and destroy the record after the 10th failure (Apple Platform Security, "Escrow security for iCloud
   Keychain"). Signal's secure value recovery stretches a PIN with Argon2 and relies on an SGX enclave
   to cap guesses; without it, a service attacker could run an "offline" brute-force attack (Signal
   blog, 19 Dec 2019). WhatsApp keeps per-user backup keys in an HSM-based Backup Key Vault (2021).
   With Advanced Data Protection, Apple deletes the service keys it could use and recovery needs a
   recovery contact or recovery key (Apple Platform Security, "Advanced Data Protection for iCloud").
6. **New-device transfer.** The new device makes an ECDH P-256 key pair; the old device commits to an
   ephemeral key (SHA-256 of its public key), receives the new device's public key, opens the
   commitment, and both show a six-digit code: the first four bytes of SHA-256("vault-recovery sas
   v1" ‖ E_pub ‖ N_pub) as a big-endian integer mod 10^6. Committing first is what stops a relay
   from searching for keys whose codes collide (the idea is Vaudenay 2005). *Amended 31 Dec 2026
   (review V1):* Vaudenay's SAS-MCA protocol commits to random strings and compares their XOR, with an
   extractable or equivocable commitment; this lab's hash variant is not that protocol, and his
   theorem is not claimed for it. The page states its assumptions instead: an authentic comparison,
   commit-before-open ordering, a fresh single-use session per attempt, one chance in 10^6 per
   session for a relay, and retries that add up.

---

## SCOPE — exhibits, in order

1. **One key, five wraps.** A note encrypted under a vault key; the server's record with every wrap;
   each recovery path run and compared byte for byte with the vault key.
2. **What a password guess costs.** In-page known-answer tests; PBKDF2 and Argon2id timed per guess
   on this device; a wrong password refused by the GCM tag.
3. **Recovery codes and trustees.** A 128-bit code typed back (a typo refused, strict parsing named);
   k-of-n trustee shares: any k rebuild the key; fewer than k distinct shares are refused by the
   policy before interpolation (amended 31 Dec 2026, review V2), and a separate math aside shows k − 1
   shares leave every key byte possible; a damaged share is refused as inconsistent beyond k, and by
   the GCM tag at exactly k.
4. **The lost-device ceremony.** Old device present: commitment, two codes, verified transfer; a
   server that swaps keys makes the codes differ, and confirming anyway (an override) hands it the
   key; a server that opens a key other than its commitment is refused by the new device; every
   session is single-use (amended 31 Dec 2026, review V1). Old device
   lost: recover from code or trustees, enroll, revoke, and rotate — the lost device's old key fails
   on the rotated vault.
5. **The server is breached.** The stolen record; a real dictionary attack on the password wrap
   under chosen KDF settings; the cost of each other wrap; a four-digit PIN behind a 10-guess counter
   versus the same record searched offline.
6. **End to end, until escrow.** The §4.1d fixture, plus a setting with the escrow key in separate
   (modelled) custody, so that database theft and escrow-key compromise are shown as separate events
   (amended 31 Dec 2026, review V3).
7. **Challenge.** Recover a vault key from a stolen database within a work budget.

Non-goals (said on the page and in the README): real HSMs or enclaves (the guess counter is a
modelled state machine, labelled so), SRP or OPAQUE login, authenticated delivery of trustee shares
(shares are handed over directly), the WebAuthn passkey flows (see crypto-lab-webauthn), KMS key
hierarchies (see crypto-lab-envelope-kms), real networks, storage or persistence.

---

## SECURITY / CORRECTNESS INVARIANTS

1. Every wrap is AES-256-GCM with a fresh 12-byte nonce and a domain-separating AAD per path
   ("vault-recovery <path>-wrap v1"); every unwrap fails closed on a tag mismatch and never returns
   unauthenticated bytes.
2. The server record never contains the vault key, a KEK, the password or the recovery code
   (checked by scanning the record, tested).
3. Every recovery verdict compares the recovered key with the vault key byte for byte and decrypts the
   note; no verdict is taken from a flag.
4. The UI uses `crypto.getRandomValues`; tests inject seeded bytes; a test pins the default.
5. Shamir combine rejects duplicate x, x = 0, and shares of different lengths. Trustee recovery
   enforces the policy before interpolating: k distinct shares, each with 1 ≤ x ≤ n and 32 bytes;
   shares beyond k must lie on the polynomial through the first k.
6. The recovery-code parser rejects wrong length, characters outside the Crockford alphabet and
   non-zero padding bits (the aliases I, L → 1 and O → 0 are accepted, as Crockford specifies).
7. The new device refuses an opened key that does not match the commitment, and shows no code. The
   old device sends only on an explicit "the codes match"; any decision retires the session, and a
   retired session refuses every later call.

## EDGE CASES (each fails closed with a named message)

Wrong password, mistyped recovery code, a code of the wrong length or alphabet, fewer than k trustee
shares, a duplicated trustee, a malformed share (x outside 1..n, wrong length), inconsistent shares
beyond k, a commitment mismatch, a decision that is not an explicit confirmation, a second decision
on a retired session, codes that differ, a vault rotated after the device was lost, a PIN record
locked after 10 wrong tries, an empty password.

## EXTENSION SEAMS (marked `// [extension] point`, not built)

A `Wrap` path interface for an OPAQUE- or SRP-protected escrow; a `Guard` interface where a real HSM
or enclave would replace the modelled counter.

---

## ACCEPTANCE CHECKS — expected values derived independently

Published vectors (copied from the source, never from the implementation):

- **A. PBKDF2-HMAC-SHA256**, RFC 7914 §11: ("passwd", "salt", c = 1, 64 bytes) = `55ac046e…d3a19783`;
  ("Password", "NaCl", c = 80000, 64 bytes) = `4ddcd8f6…97f33c8d`. Both span two SHA-256 output blocks.
- **B. Argon2id**, RFC 9106 §5.3 (t = 3, m = 32 KiB, p = 4, secret and associated data):
  tag `0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659`.
- **C. HKDF-SHA256**, RFC 5869 A.1: OKM `3cb25f25…5865` (42 bytes).
- **D. AES-256-GCM**, GCM specification (McGrew and Viega) test case 15: 64-byte plaintext (four blocks),
  ciphertext `522dc1f0…898015ad`, tag `b094dac5d93471bdec1a502270e3cc6c`.
- **E. ECDH P-256**, RFC 5903 §8.1: shared secret x = `d6840f6b…4b9442de`.

Brief author's computations (a separate Python script, `hashlib`/`hmac` and a hand-written GF(2^8)
multiply; reproduced in the tests by a second route):

- **F. Recovery code** of bytes 00…0f = `000G40R40M30E209185GR38E1W`; of 16 × ff = 26 characters ending
  in `W` (the last character carries 3 data bits and 2 zero bits).
- **G. GF(2^8)**: 0x53 · 0xCA = 0x01 (FIPS 197 §4.2's own example). Shares of the secret bytes 53 ca
  with coefficients 11 07: x = 1 → `42cd`, x = 2 → `71c4`, x = 3 → `60c3`; any two rebuild `53ca`.
- **H. Recovery-code KEK** for code bytes 00…0f, salt 16 × aa:
  `086686f1fbb9b2d19da2ebddd46e96f3cb3dc54334548d63661c0adf74a2eb6e`.
- **I. Six-digit code** for E_pub = RFC 5903's g^i and N_pub = g^r (uncompressed): `693901`;
  commitment SHA-256(g^i) = `320e65a0…4e299df8`.
- **J. Challenge predictions**, from the game's rules (budget 2^20 = 1,048,576 PBKDF2 iterations, a
  256-entry guess list, the password uniform over it): fast-kdf (c = 1,000) affords all 256 → success
  1; slow-kdf (c = 100,000) affords 10 → success 10/256; random-password (72-bit random password) →
  0 for any list-searching program (at most 1,048/2^72 for any program); escrow → 1 with no guesses.
- **K. Ceremony fail-closed paths** (added 31 Dec 2026, review V1), from the protocol's rules: a
  relay that opens a key whose SHA-256 (recomputed with node:crypto in the test) is not the
  commitment → the new device shows no code and every decision is refused; any decision other than
  the literal "codes-match" sends nothing; after one decision every later decision is refused, and
  two racing decisions send once; two sessions draw two different ephemeral keys.
- **L. Trustee policy** (added 31 Dec 2026, review V2), from the policy "k distinct well-formed
  shares", with k = 3, n = 5: shares {1,2}, {5,3} and {4} → refused before interpolation; {4,1,5} →
  opened; {1,1,2} and {1, (x = 1 with share 2's bytes), 3} → duplicate; x = 0, x = 6, x = 1.5 or a
  31-byte share → malformed; four shares with one byte flipped in any one → inconsistent; three shares
  with one byte flipped → interpolated, refused by the GCM tag.
- **M. Custody** (added 31 Dec 2026, review V3): escrow on, key in separate custody → the stolen
  record holds a 60-byte escrow wrap (12 + 32 + 16), the breach holds no escrow key and opens nothing.

## MUTATIONS (each breaks the mechanism behind a verdict)

Planned before the build: PBKDF2 iterations ignored; Argon2id's associated data dropped; HKDF info
changed on one side only; the code encoded without its padding, or parsed accepting non-zero
padding; GF(2^8) reduced by the wrong polynomial; Shamir interpolation with a wrong Lagrange term;
combine accepting a duplicate trustee; the six-digit code computed from one key only; the old phone
wrapping to the true key despite a swap; rotation that keeps the old vault key; the dictionary
attack skipping an entry; the PIN counter never locking; the breach not reaching the escrow key;
the negative-claim text removed; a check inside the fixture switched off. Added 31 Dec 2026 (review):
the commitment check bypassed; a send without explicit confirmation; a session not retired; the
threshold policy, the duplicate check, the consistency check or the x ≤ n check removed; the breach
reaching an escrow key in separate custody; the lost phone's old copy tested against the rotated
ciphertext. For the Challenge: the
scorer inverted, the budget unenforced or uncharged, guesses derived at the wrong count, escrow on
the wrong exercise or opening under any key, the password not the drawn rank, sticky failure
forgotten, malformed answers or guesses accepted, an answer before the breach, and secrets not from
the game's random source. The concrete patches are in `scripts/mutate.mjs` and
`mutations/check-student-challenge.mjs`.

---

## NEGATIVE CLAIM (§4.1d)

**"Wrapping the vault key on your devices keeps it from the server only for the wraps the server
cannot open. With server-held escrow, a breach that reaches the escrow key opens the vault without a
single guess — while every end-to-end check on this page passes."**

Evidence fixture: Exhibit 06 with escrow on. Every check is enforced and green (the record holds no
key, password or code; the note opens only under the vault key; every wrap authenticates; the
escrow wrap opens as designed), and the breach opens the vault in one unwrap: verdict
`EVERY CHECK PASSED — AND THE BREACH OPENED THE VAULT`, with the negative claim on screen.

---

## CARD METADATA (for the catalog session)

Title: Vault Recovery. Subtitle as above. Suggested categories: PROTOCOLS, HASHING & KDFS. Level:
intermediate. Chips: AES-256-GCM, PBKDF2, Argon2id, HKDF, Shamir SSS, ECDH P-256. Accent #e6a4c8.

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
