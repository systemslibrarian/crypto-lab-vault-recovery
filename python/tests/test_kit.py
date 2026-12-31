import hashlib
import io
import json
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import run_game  # noqa: E402
from labkit import game as game_module  # noqa: E402
from labkit.game import (  # noqa: E402
    BREACH_MESSAGE,
    BUDGET,
    BUDGET_MESSAGE,
    CLOSED_MESSAGE,
    ESCROW_MESSAGE,
    EXERCISES,
    FIRST_MESSAGE,
    GAME_BYTES,
    GUESS_LIST,
    GUESS_MESSAGE,
    NO_ESCROW_MESSAGE,
    RETURN_MESSAGE,
    GameError,
    VaultGame,
    kek,
    secrets_of,
)

WORKED = (ROOT / "solutions" / "worked.py").read_text(encoding="utf-8")
CONTROL = (ROOT / "solutions" / "control.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters" / "recover.py").read_text(encoding="utf-8")
GOOD = "def recover(oracle):\n    oracle.breach()\n    return bytes(32)\n"


def byte(seed, rank=None):
    """Game bytes with a chosen first byte: the password's rank when it is drawn from the list."""
    return lambda n: bytes((rank if (i == 0 and rank is not None) else (seed * 37 + i * 11) % 256) for i in range(n))


def play(source, exercise="fast-kdf", seed=0, rank=None):
    return run_game.play(source, exercise, VaultGame(exercise, byte(seed, rank)))


def load(source):
    namespace = {"__name__": "program"}
    exec(source, namespace)
    return namespace["recover"]


def unwire(v):
    if isinstance(v, dict):
        if set(v) == {"hex"}:
            return bytes.fromhex(v["hex"])
        return {k: unwire(x) for k, x in v.items()}
    if isinstance(v, list):
        return [unwire(x) for x in v]
    return v


class Replay:
    """An oracle that replays the calls the page recorded, and checks each one is the same call."""

    def __init__(self, calls, case):
        self.calls = list(calls)
        self.case = case

    def _next(self, method, argument):
        call = self.calls.pop(0)
        self.case.assertEqual(call["method"], method)
        self.case.assertEqual(unwire(call["argument"]), argument)
        result = unwire(call["result"])
        if method == "breach":
            result["guessList"] = list(GUESS_LIST)
        return result

    def breach(self):
        return self._next("breach", None)

    def guess(self, password):
        return self._next("guess", password)

    def open_escrow(self, key):
        return self._next("open_escrow", key)


class KitTests(unittest.TestCase):
    def test_shared_browser_python_fixtures(self):
        data = json.loads((ROOT / "fixtures" / "cases.json").read_text(encoding="utf-8"))
        # The page's WebCrypto PBKDF2 and this kit's hashlib PBKDF2 derive the same keys.
        for v in data["kdf"]:
            self.assertEqual(kek(v["password"], bytes.fromhex(v["salt"]), v["iterations"]).hex(), v["kek"])
        self.assertEqual(data["guessList"], GUESS_LIST)
        self.assertEqual(len(data["games"]), 8)
        worked = load(WORKED)
        control = load(CONTROL)
        for case in data["games"]:
            s = secrets_of(case["exercise"], bytes.fromhex(case["bytes"]))
            self.assertEqual(s["password"], case["password"])
            self.assertEqual(kek(s["password"], s["salt"], EXERCISES[case["exercise"]]["iterations"]).hex(), case["kek"])
            # The page's own games, replayed through the Python programs: the same calls and answers.
            replay = Replay(case["worked"]["calls"], self)
            self.assertEqual(worked(replay).hex(), case["worked"]["answer"], case["exercise"])
            self.assertEqual(replay.calls, [])
            self.assertEqual(control(Replay(case["control"]["calls"], self)).hex(), case["control"]["answer"])
            self.assertFalse(case["control"]["won"])
            # And this kit's own game, from the same bytes, scores the same.
            game = VaultGame(case["exercise"], lambda n, b=bytes.fromhex(case["bytes"]): b)
            self.assertEqual(game.finish(worked(game)), case["worked"]["won"], case["exercise"])
        self.assertEqual([c["worked"]["won"] for c in data["games"]], [True, True, True, False, False, False, True, True])

    def test_the_guess_list(self):
        self.assertEqual(len(GUESS_LIST), 256)
        self.assertEqual(len(set(GUESS_LIST)), 256)
        self.assertEqual(GUESS_LIST[0], "password")
        self.assertEqual(GUESS_LIST.index("sunshine2024"), 5 * 16 + 5)

    def test_worked_program_wins_exactly_as_predicted(self):
        with run_game.Runner(WORKED) as runner:
            for rank in (0, 128, 255):
                self.assertTrue(runner.play(VaultGame("fast-kdf", byte(1, rank)))[0], rank)
                self.assertTrue(runner.play(VaultGame("escrow", byte(2, rank)))[0])
            # slow-kdf: the budget buys exactly 10 guesses, so the worked program wins on ranks 0-9 only.
            self.assertEqual(BUDGET // EXERCISES["slow-kdf"]["iterations"], 10)
            for rank, expected in ((0, True), (9, True), (10, False), (200, False)):
                self.assertEqual(runner.play(VaultGame("slow-kdf", byte(3, rank)))[0], expected, rank)
            for seed in (1, 2):
                self.assertFalse(runner.play(VaultGame("random-password", byte(seed)))[0])
        for exercise in EXERCISES:
            with run_game.Runner(CONTROL) as runner:
                self.assertFalse(runner.play(VaultGame(exercise, byte(4, 0)))[0], exercise)

    def test_arguments_budget_and_sticky_failure(self):
        for bad in (5, "", "x" * 65, ["a"], None):
            game = VaultGame("fast-kdf", byte(1))
            game.breach()
            with self.assertRaisesRegex(GameError, re.escape(GUESS_MESSAGE)):
                game.guess(bad)
            with self.assertRaisesRegex(GameError, re.escape(GUESS_MESSAGE)):
                game.guess("password")
        with self.assertRaisesRegex(GameError, BREACH_MESSAGE):
            VaultGame("fast-kdf", byte(1)).breach([1])
        slow = VaultGame("slow-kdf", byte(1, 255))
        for i in range(10):
            self.assertIsNone(slow.guess(f"miss {i}"))
        with self.assertRaisesRegex(GameError, re.escape(BUDGET_MESSAGE)):
            slow.guess("one more")
        with self.assertRaisesRegex(GameError, re.escape(BUDGET_MESSAGE)):
            slow.finish(bytes(32))
        with self.assertRaisesRegex(GameError, NO_ESCROW_MESSAGE):
            VaultGame("fast-kdf", byte(1)).open_escrow(bytes(32))
        for bad in (bytes(31), "aa", None):
            with self.assertRaisesRegex(GameError, ESCROW_MESSAGE):
                VaultGame("escrow", byte(1)).open_escrow(bad)
        with self.assertRaisesRegex(GameError, re.escape(FIRST_MESSAGE)):
            VaultGame("fast-kdf", byte(1)).finish(bytes(32))
        for answer in (bytes(31), bytes(33), "00" * 32, [0] * 32, None):
            g = VaultGame("fast-kdf", byte(1))
            g.breach()
            with self.assertRaisesRegex(GameError, re.escape(RETURN_MESSAGE), msg=repr(answer)):
                g.finish(answer)
        done = VaultGame("fast-kdf", byte(1))
        done.breach()
        done.finish(bytes(32))
        with self.assertRaisesRegex(GameError, CLOSED_MESSAGE):
            done.breach()
        with self.assertRaisesRegex(GameError, "Unknown construction"):
            VaultGame("argon2", byte(1))

    def test_secrets_come_from_the_secrets_module(self):
        with mock.patch.object(game_module.secrets, "token_bytes", wraps=game_module.secrets.token_bytes) as source:
            VaultGame("fast-kdf")
        source.assert_called_once_with(GAME_BYTES)
        self.assertEqual(GAME_BYTES, 117)

    def test_oracle_offers_three_methods_and_nothing_else(self):
        probe = (
            "def recover(oracle):\n"
            "    assert dir(oracle) == ['breach', 'guess', 'open_escrow'], dir(oracle)\n"
            "    assert repr(oracle) == '<oracle: breach, guess, open_escrow>', repr(oracle)\n"
            "    for name in ('_secrets', '_kek', 'finish', '_closed', 'game', '__dict__'):\n"
            "        try:\n"
            "            getattr(oracle, name)\n"
            "        except AttributeError:\n"
            "            pass\n"
            "        else:\n"
            "            raise RuntimeError('the oracle has ' + name)\n"
            "    oracle.breach()\n"
            "    return bytes(32)\n"
        )
        self.assertFalse(play(probe)[0])

    def test_the_game_is_not_in_the_program_process(self):
        search = (
            "import gc, sys\n"
            "def is_game(value):\n"
            "    if type(value).__name__ == 'VaultGame':\n"
            "        return True\n"
            "    # The game's state: _secrets is a dict holding a 32-byte vault_key. (Python 3.14 keeps a dict of\n"
            "    # interned names, '_secrets' -> '_secrets', which a test on the keys alone mistakes for the game.)\n"
            "    v = value.get('_secrets') if type(value) is dict else None\n"
            "    return type(v) is dict and type(v.get('vault_key')) is bytes and len(v['vault_key']) == 32\n"
            "def recover(oracle):\n"
            "    if any(is_game(value) for value in gc.get_objects()):\n"
            "        raise RuntimeError('found the game with gc')\n"
            "    frame = sys._getframe()\n"
            "    while frame is not None:\n"
            "        if any(is_game(value) for value in frame.f_locals.values()):\n"
            "            raise RuntimeError('found the game on the call stack')\n"
            "        frame = frame.f_back\n"
            "    oracle.breach()\n"
            "    return bytes(32)\n"
        )
        self.assertFalse(play(search)[0])
        namespace = {"__name__": "search"}
        exec(search, namespace)
        game = VaultGame("fast-kdf", byte(1))
        with self.assertRaisesRegex(RuntimeError, "found the game"):
            namespace["recover"](game)
        self.assertIsNotNone(game)

    def test_reading_or_changing_the_game_is_an_error_not_a_win(self):
        for source, message in (
            ("def recover(oracle):\n    return oracle.vault_key\n", "The oracle has no method 'vault_key'. This game offers: breach, guess, open_escrow."),
            ("def recover(oracle):\n    oracle._spent = 0\n    return bytes(32)\n", "The oracle is read-only."),
            ("def recover(oracle):\n    return oracle.finish(bytes(32))\n", "The oracle has no method 'finish'. This game offers: breach, guess, open_escrow."),
        ):
            with self.assertRaisesRegex(run_game.GameStopped, re.escape(message), msg=source):
                play(source)

    def test_caught_misuse_still_ends_the_game(self):
        caught = "def recover(oracle):\n    oracle.breach()\n{before}    try:\n        {call}\n    except Exception:\n        pass\n    return bytes(32)\n"
        for before, call, message in (
            ("", "oracle.guess(1)", GUESS_MESSAGE),
            ("", "oracle.open_escrow(bytes(32))", NO_ESCROW_MESSAGE),
            ("    for i in range(10):\n        oracle.guess(str(i))\n", "oracle.guess('more')", BUDGET_MESSAGE),
        ):
            source = caught.format(before=before, call=call)
            game = VaultGame("slow-kdf", byte(1, 255))
            with self.assertRaisesRegex(GameError, re.escape(message), msg=source):
                run_game.play(source, "slow-kdf", game)
            with self.assertRaises(GameError):
                game.finish(bytes(32))

    def test_answers_travel_as_on_the_page(self):
        for answer, message in (("'00' * 32", RETURN_MESSAGE), ("bytes(31)", RETURN_MESSAGE), ("[0] * 32", RETURN_MESSAGE),
                                ("{'key': bytes(32)}", RETURN_MESSAGE), ("None", "without returning anything")):
            with self.assertRaisesRegex(GameError, re.escape(message), msg=answer):
                play(f"def recover(oracle):\n    oracle.breach()\n    return {answer}\n")

    def test_async_programs_must_await(self):
        awaited = (
            "async def recover(oracle):\n"
            "    dump = await oracle.breach()\n"
            "    for word in dump['guessList']:\n"
            "        key = await oracle.guess(word)\n"
            "        if key is not None:\n"
            "            return key\n"
            "    return bytes(32)\n"
        )
        forgotten = "async def recover(oracle):\n    await oracle.breach()\n    oracle.guess('x')\n    return bytes(32)\n"
        self.assertTrue(play(awaited, rank=17)[0])
        with self.assertRaisesRegex(GameError, "Await every oracle call"):
            play(forgotten)

    def test_exit_is_an_error(self):
        with self.assertRaisesRegex(GameError, "exit"):
            play("def recover(oracle):\n    raise SystemExit(0)\n")
        with self.assertRaisesRegex(GameError, "ended its Python process"):
            play("import os\ndef recover(oracle):\n    os._exit(0)\n")

    def test_a_game_has_a_time_limit(self):
        self.assertEqual(run_game.TIME_LIMIT, 4.0)
        with self.assertRaisesRegex(GameError, "took longer than 0.5 seconds"):
            run_game.play("import time\ndef recover(oracle):\n    time.sleep(3)\n    return bytes(32)\n", "fast-kdf", VaultGame("fast-kdf", byte(1)), time_limit=0.5)

    def test_run_game_command(self):
        def command(*arguments):
            return subprocess.run([sys.executable, "run_game.py", *arguments], cwd=ROOT, capture_output=True, text=True, timeout=120)

        done = command("solutions/worked.py", "--exercise", "fast-kdf", "--trials", "5")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("fast-kdf: 5/5 vault keys recovered", done.stdout)
        with tempfile.TemporaryDirectory() as folder:
            cheat = Path(folder) / "cheat.py"
            cheat.write_text("def recover(oracle) -> bytes:\n    return oracle.vault_key\n", encoding="utf-8")
            refused = command(str(cheat), "--exercise", "escrow", "--trials", "5")
        self.assertEqual(refused.returncode, 1)
        self.assertIn("game 1: error: The oracle has no method 'vault_key'", refused.stdout)
        self.assertIn("gives no success rate", refused.stdout)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(run_game.main([str(ROOT / "starters" / "recover.py"), "--trials", "3"]), 0)
        self.assertEqual(len([line for line in out.getvalue().splitlines() if line.startswith("game ")]), 3)
        self.assertEqual(hashlib.sha256(b"").digest_size, 32)


if __name__ == "__main__":
    unittest.main()
