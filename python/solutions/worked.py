def recover(oracle) -> bytes:
    dump = oracle.breach()
    if dump["escrow"]:
        # The provider kept its escrow key on the breached servers: no guessing needed.
        return oracle.open_escrow(dump["escrow"]["key"])
    # Each guess costs the record's PBKDF2 iterations; spend the budget on the likeliest passwords.
    affordable = dump["budget"] // dump["kdf"]["iterations"]
    for word in dump["guessList"][:affordable]:
        key = oracle.guess(word)
        if key is not None:
            return key
    return bytes(32)
