"""Native mirror of the Vault Recovery Challenge: breach the provider, recover one vault key.

For this classroom game only. The page builds each record for real: PBKDF2-HMAC-SHA256 of the
user's password, and the vault key wrapped with AES-256-GCM under it (src/challenge/vault-game.ts);
each guess there runs PBKDF2 and the GCM check. Python's standard library has PBKDF2 but no AES,
so this kit runs the same PBKDF2 with hashlib and checks a guess by comparing the derived key with
the record's true key-encryption key. The outcome of every guess is the same; the wraps it hands
out are the page's format but are only used as opaque bytes. python/fixtures/cases.json pins this
kit's PBKDF2 and guess list against records the page built, and replays the page's own games.
"""

import hashlib
import hmac
import secrets

BUDGET = 2 ** 20
KDF_NAME = "PBKDF2-HMAC-SHA256"
PASSWORD_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
GAME_BYTES = 1 + 12 + 16 + 32 + 12 + 32 + 12

BASES = ["password", "qwerty", "dragon", "monkey", "letmein", "sunshine", "princess", "football",
         "iloveyou", "shadow", "master", "welcome", "baseball", "superman", "trustno1", "flower"]
ENDINGS = ["", "1", "123", "!", "12", "2024", "1!", "01", "2025", "99", "#1", "007", "2026", "?", "69", "11"]
# Ranked ending first: every bare word, then every word + "1", and so on.
GUESS_LIST = [base + ending for ending in ENDINGS for base in BASES]

EXERCISES = {
    "fast-kdf": {"iterations": 1_000, "password": "list", "escrow": False},
    "slow-kdf": {"iterations": 100_000, "password": "list", "escrow": False},
    "random-password": {"iterations": 1_000, "password": "random", "escrow": False},
    "escrow": {"iterations": 100_000, "password": "random", "escrow": True},
}

# The same refusal texts as the page (src/challenge/vault-game.ts).
GUESS_MESSAGE = "guess takes one password: a string of 1 to 64 characters."
BUDGET_MESSAGE = f"Work budget spent: another guess would pass {BUDGET:,} PBKDF2 iterations."
ESCROW_MESSAGE = "open_escrow takes one 32-byte key."
NO_ESCROW_MESSAGE = "This vault has no escrow wrap."
BREACH_MESSAGE = "breach takes no arguments."
FIRST_MESSAGE = "Read the stolen record first: call oracle.breach()."
RETURN_MESSAGE = "Return the vault key: exactly 32 bytes."
CLOSED_MESSAGE = "This game is already closed."


class GameError(Exception):
    """A fail-closed game contract violation."""


def secrets_of(exercise, data):
    """Slice the game's random bytes exactly as the page does."""
    rank = data[0] if EXERCISES[exercise]["password"] == "list" else None
    password = GUESS_LIST[rank] if rank is not None else "".join(PASSWORD_ALPHABET[b & 63] for b in data[1:13])
    return {
        "password": password, "rank": rank, "salt": bytes(data[13:29]), "vault_key": bytes(data[29:61]),
        "nonce": bytes(data[61:73]), "escrow_key": bytes(data[73:105]), "escrow_nonce": bytes(data[105:117]),
    }


def kek(password, salt, iterations):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, 32)


class VaultGame:
    """One game with a sticky-failure oracle.

    Your program never receives this object: run_game.py gives it an oracle with the methods
    breach, guess and open_escrow and nothing else, as the page does.
    """

    def __init__(self, exercise="fast-kdf", random_bytes=None):
        if exercise not in EXERCISES:
            raise GameError("Unknown construction.")
        data = (random_bytes or secrets.token_bytes)(GAME_BYTES)
        if not isinstance(data, (bytes, bytearray)) or len(data) != GAME_BYTES:
            raise GameError("Random source returned an invalid byte string.")
        self._exercise = exercise
        self._ex = EXERCISES[exercise]
        self._secrets = secrets_of(exercise, bytes(data))
        self._kek = kek(self._secrets["password"], self._secrets["salt"], self._ex["iterations"])
        self._spent = 0
        self._guesses = 0
        self._read = False
        self._closed = False
        self._failure = None

    def _fail(self, error):
        if self._failure is None:
            self._failure = error if isinstance(error, GameError) else GameError(str(error))
        raise self._failure

    def _check_open(self):
        if self._failure is not None:
            raise self._failure
        if self._closed:
            raise GameError(CLOSED_MESSAGE)

    def breach(self, argument=None):
        """breach() -> dict: the stolen record."""
        self._check_open()
        if not (argument is None or argument == []):
            self._fail(GameError(BREACH_MESSAGE))
        self._read = True
        s = self._secrets
        return {
            "kdf": {"name": KDF_NAME, "iterations": self._ex["iterations"], "salt": s["salt"]},
            # Opaque here: the page's wrap is AES-256-GCM, which the standard library cannot open.
            "passwordWrap": s["nonce"] + hashlib.sha256(b"kit wrap" + self._kek).digest() + bytes(16),
            "escrow": {"wrapped": s["escrow_nonce"] + bytes(48), "key": s["escrow_key"]} if self._ex["escrow"] else None,
            "guessList": list(GUESS_LIST),
            "budget": BUDGET,
        }

    @property
    def guesses(self):
        return self._guesses

    def guess(self, password=None):
        """guess(password) -> the vault key, or None. Costs the record's iteration count."""
        self._check_open()
        try:
            if type(password) is not str or not 1 <= len(password) <= 64:
                raise GameError(GUESS_MESSAGE)
            if self._spent + self._ex["iterations"] > BUDGET:
                raise GameError(BUDGET_MESSAGE)
        except GameError as error:
            self._fail(error)
        self._spent += self._ex["iterations"]
        self._guesses += 1
        derived = kek(password, self._secrets["salt"], self._ex["iterations"])
        return self._secrets["vault_key"] if hmac.compare_digest(derived, self._kek) else None

    def open_escrow(self, key=None):
        """open_escrow(key) -> the vault key, or None."""
        self._check_open()
        try:
            if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
                raise GameError(ESCROW_MESSAGE)
            if not self._ex["escrow"]:
                raise GameError(NO_ESCROW_MESSAGE)
        except GameError as error:
            self._fail(error)
        return self._secrets["vault_key"] if hmac.compare_digest(bytes(key), self._secrets["escrow_key"]) else None

    def finish(self, answer):
        """Score once: True when the answer is the vault key."""
        self._check_open()
        if not self._read:
            self._fail(GameError(FIRST_MESSAGE))
        if not isinstance(answer, (bytes, bytearray)) or len(answer) != 32:
            self._fail(GameError(RETURN_MESSAGE))
        self._closed = True
        return bytes(answer) == self._secrets["vault_key"]
