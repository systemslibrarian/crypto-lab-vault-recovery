import hashlib


def recover(oracle) -> bytes:
    # Control: hash the likeliest password and call that the vault key.
    # The vault key is random and only wrapped under the password, so this never opens it.
    dump = oracle.breach()
    return hashlib.sha256(dump["guessList"][0].encode()).digest()
