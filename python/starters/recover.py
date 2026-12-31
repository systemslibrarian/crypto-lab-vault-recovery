def recover(oracle) -> bytes:
    # The provider's database, stolen: one user's record.
    dump = oracle.breach()
    # dump["kdf"]: {"name": "PBKDF2-HMAC-SHA256", "iterations": c, "salt": bytes}
    # dump["passwordWrap"]: the vault key, AES-256-GCM-wrapped under PBKDF2(password).
    # dump["escrow"]: None, or {"wrapped": bytes, "key": bytes} if the provider kept escrow.
    # dump["guessList"]: 256 candidate passwords, likeliest first.
    # dump["budget"]: your work budget, in PBKDF2 iterations.
    # oracle.guess(password) -> the 32-byte vault key, or None. Costs c iterations.
    # oracle.open_escrow(key) -> the 32-byte vault key, or None.
    # TODO: recover the vault key. This tries one password.
    key = oracle.guess(dump["guessList"][0])
    return key if key is not None else bytes(32)
