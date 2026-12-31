# Vault Recovery — Python kit

Breach a vault provider and recover a user's vault key from the stolen database, in plain Python.

```bash
python run_game.py starters/recover.py --exercise fast-kdf
python run_game.py solutions/worked.py --exercise slow-kdf --trials 64
python -m unittest discover -s tests -v
```

Your program defines `def recover(oracle) -> bytes:`. It calls `oracle.breach()` for the stolen
record, then `oracle.guess(password)` — which costs the record's PBKDF2 iteration count from a
budget of 1,048,576 iterations and returns the 32-byte vault key or `None` — and, where the provider
kept escrow, `oracle.open_escrow(key)`. It returns the 32-byte vault key.

As on the page, your program runs in a separate Python process. It receives an oracle with the
methods `breach`, `guess` and `open_escrow` and nothing else. A guess beyond the budget, a bad
argument, a malformed answer, an exception or more than 4 seconds ends the whole run.

## Exercises

- `fast-kdf`: a password from the 256-entry guess list, PBKDF2 with 1,000 iterations.
- `slow-kdf`: the same, with 100,000 iterations.
- `random-password`: a random 12-character password (72 bits), 1,000 iterations.
- `escrow`: a random password, 100,000 iterations, and an escrow wrap whose key was on the breached servers.

## Files

- `labkit/game.py` — the game. The page wraps each vault key with AES-256-GCM under
  PBKDF2-HMAC-SHA256 of the password and opens it for every guess; Python's standard library has no
  AES, so this kit runs the same PBKDF2 with `hashlib` and compares the derived key with the
  record's. Every guess has the same outcome as on the page.
- `fixtures/cases.json` — records the page built (password, salt, iterations and the key PBKDF2
  derived in WebCrypto) and eight games the page played, with every call each program made.
- `starters/recover.py` — one guess at the likeliest password.
- `solutions/worked.py` — open the escrow if the breach holds its key; otherwise spend the budget
  down the list: success 1, 10/256, 0, 1.
- `solutions/control.py` — a hash of the likeliest password as the key: never a win.
