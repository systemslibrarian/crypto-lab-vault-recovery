# Build decisions — Vault Recovery

Decisions made while building the lab without the owner in the loop, recorded so they can be
reviewed. Written 31 December 2026.

1. **Scope against neighbours.** Envelope KMS already teaches AES Key Wrap, DEK/KEK envelopes and
   KEK rotation on the server side; WebAuthn already checks the BE/BS backup flags and runs a
   synthetic *account*-recovery exercise. This lab therefore wraps with AES-256-GCM (not RFC 3394)
   and is about recovering the *data* key of an end-to-end-encrypted vault, which an account reset
   cannot do. Both labs are linked under Related demos.
2. **Argon2id from a library.** WebCrypto has no memory-hard KDF. Argon2id comes from
   `@noble/hashes` 2.5.0 at the time (since bumped by Dependabot; `package.json` holds the pin) (already in the dependency tree through the shared Challenge component),
   pinned exactly and checked on the page against RFC 9106 §5.3. The teaching subject is the
   recovery architecture, not Argon2's internals, so its internals are not re-implemented.
3. **Shamir over GF(2^8), byte-wise.** Chosen over a prime field so a 32-byte key splits without
   encoding issues and so the field's arithmetic can be checked against FIPS 197's own example.
   Shamir Gate already teaches sharing over GF(p).
4. **Recovery-code format.** 128 bits in Crockford base32 (26 characters, two zero padding bits),
   because it is case-insensitive and drops the look-alike letters; the parser accepts Crockford's
   aliases (I, L → 1; O → 0) and refuses U, a wrong length and non-zero padding.
5. **Six-digit codes with a commitment.** The ceremony commits to the old phone's ephemeral key
   before the new phone's key is seen, after Vaudenay (2005). The page does not demonstrate a relay
   grinding for a collision without the commitment: searching about 10^6 P-256 key pairs in a
   browser tab would take minutes, and a faked search would break the "real computation" rule. The
   reason for the commitment is stated in text instead.
6. **The PIN guard is a model.** A ten-try counter is a state machine in the page, labelled as a
   model on the page and in the README; what makes a real one hold is hardware. The offline search
   of the same record is real (PBKDF2, 1,000 iterations per PIN).
7. **The Challenge's budget.** A real attacker's limit is hardware and time, which would make
   browser results machine-dependent. The game turns it into a fixed budget of 2^20 PBKDF2
   iterations, charged per guess while the guess itself runs the real KDF and GCM check. This makes
   every prediction exact (1, 10/256, 0, 1). The browser suite asserts only the 0-or-1 exercises in
   10 games; slow-kdf's 10/256 is pinned per rank in the unit and Python tests.
8. **The guess list is invented.** 16 common words × 16 common endings, built the way crackers
   build lists; it is not taken from a breach. Bonneau (2012) is cited for why such lists work.
9. **Negative claim scope.** The claim is about this construction — escrow whose key sits where the
   breach reaches — not about escrow in general: an escrow key inside an HSM a breach does not reach
   is exhibit 05's guarded case, whose limit is stated there.
10. **Size budget.** The deferred Challenge chunk carries the twelve-entry reading list and the
    game's record builder; its gzip budget was set to 10 KiB for this lab (8 KiB in the reference
    lab, whose list has eight entries). Measured at build: about 8.3 KiB.
11. **Light palette.** Dark is the only shipped theme; the light tokens exist only so the gate can
    audit the Challenge and reading sections against a light surface, as in the reference lab.
    Light accent `#a3437a` was computed to be ≥ 3:1 against the top bar and to carry white text at
    ≥ 4.5:1.
