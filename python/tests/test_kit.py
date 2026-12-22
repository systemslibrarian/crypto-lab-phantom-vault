"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import contextlib
import hashlib
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402
import vault  # noqa: E402

unhex = bytes.fromhex
# JSON has no bytes, so the table of calls and answers writes them as {"__bytes__": hex}.
FIXTURE = json.loads(
    (ROOT / "fixtures" / "passphrase-guessing.json").read_text(encoding="utf-8"),
    object_hook=lambda row: unhex(row["__bytes__"]) if set(row) == {"__bytes__"} else row,
)
ONE, TWO = oracle.EXERCISES
FILES = {ONE: "wordlist.py", TWO: "two_settings.py"}
SAMPLE = FIXTURE["game"]
WORDLIST, PASSPHRASE = SAMPLE["wordlist"], SAMPLE["passphrase"]
CURRENT, OLD = (oracle.Stolen(*(SAMPLE[name][field] for field in oracle.Stolen._fields)) for name in ("current", "old"))
PLANS = {ONE: oracle.Plan(WORDLIST, PASSPHRASE, [OLD]), TWO: oracle.Plan(WORDLIST, PASSPHRASE, [CURRENT, OLD])}
VALUES = OLD[1:]


def program(folder, name, old="", new=""):
    """Load a program of the kit. With `old` and `new`, change it first, as a control does."""
    path = ROOT / folder / name
    if not old:
        return run_game.load_program(path)()
    source = path.read_text(encoding="utf-8")
    assert source.count(old) == 1, old
    space = {}
    exec(source.replace(old, new), space)
    return space["recover"]


def play(recover, exercise=ONE, plan=None):
    """Play one game without showing what the program prints. A given plan replaces the random one."""
    plans = mock.patch.object(oracle, "random_plan", return_value=plan) if plan else contextlib.nullcontext()
    with plans, contextlib.redirect_stdout(io.StringIO()):
        return run_game.play(recover, exercise)


class DerivationTests(unittest.TestCase):
    def test_the_published_values_are_reproduced(self):
        for row in FIXTURE["pbkdf2"]:
            output = vault.stretch(row["password"], row["salt"].encode(), row["iterations"])
            self.assertEqual(output.hex(), row["output_hex"])
        row = FIXTURE["hmac_drbg"]
        generator = vault.HmacDrbg(unhex(row["entropy_hex"]) + unhex(row["nonce_hex"]))
        size = len(row["second_output_hex"]) // 2
        generator.generate(size)
        self.assertEqual(generator.generate(size).hex(), row["second_output_hex"])

    def test_the_passwords_from_openssl_are_reproduced(self):
        rows = FIXTURE["derivations"] + [SAMPLE["old"], SAMPLE["current"]]
        self.assertGreater(max(row["attempts"] for row in rows), 2)
        self.assertGreater(max(row["extra_requests"] for row in rows), 0)
        for row in rows:
            with self.subTest(row["passphrase"], version=row["version"]):
                values = [row[name] for name in ("service", "username", "version")]
                salt = vault.make_salt(*values)
                self.assertEqual(salt.hex(), row["salt_hex"])
                self.assertEqual(vault.stretch(row["passphrase"], salt, row["iterations"]).hex(), row["seed_hex"])
                self.assertEqual(vault.site_password(row["passphrase"], *values, row["iterations"]), row["password"])

    def test_the_characters_are_those_of_the_page(self):
        self.assertEqual((len(vault.CHARSET), len(set(vault.CHARSET))), (89, 89))

        class Fixed:
            def __init__(self, *blocks):
                self.blocks = list(blocks)

            def generate(self, size):
                block = self.blocks.pop(0)
                assert len(block) == size
                return block

        # 177 is the last byte that is used. 178 and more are refused, and a refusal asks for 32 new bytes.
        self.assertEqual(vault.map_to_password(Fixed(bytes([177, 178, 255, 0] * 10))), "?a" * 10)
        self.assertEqual(vault.map_to_password(Fixed(bytes([178] * 39 + [89]), bytes([1] * 32))), "a" + "b" * 19)


class GameTests(unittest.TestCase):
    def test_the_limits_are_those_of_the_page(self):
        self.assertEqual((len(oracle.WORDS), len(set(oracle.WORDS)), len(set(oracle.SERVICES))), (32, 32, 8))
        limits = (oracle.WORDLIST_SIZE, oracle.ITERATION_LIMIT, oracle.LOW_ITERATIONS, oracle.HIGH_ITERATIONS)
        self.assertEqual(limits, (128, 1_000_000, 1_000, 600_000))
        self.assertEqual((oracle.CALL_LIMIT, oracle.BATCH_LIMIT, oracle.TEXT_LIMIT), (256, 128, 64))

    def test_info_gives_the_list_and_the_stolen_passwords_only(self):
        for exercise, records in ((ONE, [OLD]), (TWO, [CURRENT, OLD])):
            self.assertEqual(oracle.Game(exercise, PLANS[exercise]).info(), {
                "wordlist": WORDLIST,
                "stolen": [record._asdict() for record in records],
                "iteration_limit": 1_000_000,
            })

    def test_every_game_is_new(self):
        plans = [oracle.random_plan(ONE) for _ in range(200)]
        targets = [plan.stolen[0] for plan in plans]
        for plan, target in zip(plans, targets):
            self.assertEqual((len(plan.wordlist), len(set(plan.wordlist)), len(plan.stolen)), (128, 128, 1))
            self.assertIn(plan.passphrase, plan.wordlist)
            self.assertRegex(target.username, r"\Areader-[0-9a-f]{6}\Z")
            self.assertEqual(target.iterations, 1_000)
        self.assertTrue(oracle.gives_password(plans[0].passphrase, targets[0]))
        for text in plans[0].wordlist:
            self.assertRegex(text, r"\A[a-z]+-[a-z]+-\d\d\Z")
        self.assertLess(len(set(plans[0].wordlist) & set(plans[1].wordlist)), 10)
        # 200 draws: each of these is wrong with probability below 10**-6.
        self.assertGreater(len({plan.wordlist.index(plan.passphrase) for plan in plans}), 80)
        self.assertEqual({target.service for target in targets}, set(oracle.SERVICES))
        self.assertEqual({target.version for target in targets}, set(range(1, 10)))
        self.assertGreater(len({target.username for target in targets}), 195)

    def test_the_two_passwords_belong_to_one_user_and_one_passphrase(self):
        plan = oracle.random_plan(TWO)
        now, before = plan.stolen
        self.assertEqual((now.iterations, before.iterations), (600_000, 1_000))
        self.assertEqual(now[1:4], (before.service, before.username, before.version + 1))
        for record in plan.stolen:
            self.assertTrue(oracle.gives_password(plan.passphrase, record))
        # Every version is possible. 200 draws leave out one of the eight with probability below 10**-10.
        with mock.patch.object(vault, "site_password", return_value="x" * 20):
            pairs = [oracle.random_plan(TWO).stolen for _ in range(200)]
        self.assertEqual({(now.version, before.version) for now, before in pairs}, {(old + 1, old) for old in range(1, 9)})

    def test_every_part_of_the_win_condition_counts(self):
        self.assertTrue(oracle.gives_password(PASSPHRASE, OLD))
        for answer in ("", "   ", PASSPHRASE + " ", PASSPHRASE.upper(), PASSPHRASE[:-1], WORDLIST[0]):
            self.assertFalse(oracle.gives_password(answer, OLD), answer)
        for change in (
            {"service": "forum.example"}, {"username": "reader-0c4f7f"}, {"version": 6}, {"iterations": 2_000},
            {"password": OLD.password[:-1] + "!"}, {"password": OLD.password.lower()},
        ):
            self.assertFalse(oracle.gives_password(PASSPHRASE, OLD._replace(**change)), change)

    def test_the_current_password_decides(self):
        # Here the old password came from another passphrase. In a real game both come from the same one.
        other = WORDLIST[3]
        plan = PLANS[TWO]._replace(stolen=[CURRENT, OLD._replace(password=vault.site_password(other, *VALUES))])
        self.assertTrue(play(lambda _: PASSPHRASE, TWO, plan).won)
        self.assertFalse(play(lambda _: other, TWO, plan).won)

    def test_the_result_says_in_plain_words_what_happened(self):
        which = "the stolen password for library.example (version 5, 1,000 iterations)"
        right = "The master passphrase was “quartz-otter-35”."
        work = "Your program made 128 guesses and used 128,000 of 1,000,000 iterations."
        for answer, title, detail in (
            (PASSPHRASE, "Master passphrase found", f"“quartz-otter-35” gives {which} again, character for character. {work}"),
            ("", "No passphrase returned", f"Your program returned an empty text or only spaces, so it named no passphrase. {right} {work}"),
            ("letmein", "This text is not on the wordlist", f"“letmein” does not give {which}. {right} {work}"),
            (WORDLIST[0], "Wrong passphrase", f"“{WORDLIST[0]}” is on the wordlist, but it does not give {which}. {right} {work}"),
        ):
            self.assertEqual(oracle.judge(answer, PLANS[ONE], 128, 128_000), (answer == PASSPHRASE, title, detail))
        self.assertIn("made 1 guess and used 1,000 of", oracle.judge("", PLANS[ONE], 1, 1_000).detail)

    def test_the_limits_of_one_game(self):
        game = oracle.Game(ONE, PLANS[ONE])
        with mock.patch.object(vault, "site_password", return_value="x" * 20) as derivation:
            game.derive(["a", "b"], *VALUES[:3], 400_000)
            self.assertEqual(len(game.derive(["a"] * 100, *VALUES[:3], 2_000)), 100)
            with self.assertRaisesRegex(RuntimeError, r"needs 1 × 1,000 = 1,000 PBKDF2 iterations\. .* you have 0 left"):
                game.derive(["a"], *VALUES)
            self.assertEqual(derivation.call_count, 102)
            asking = oracle.Game(ONE, PLANS[ONE])
            asking.derive(["a"], *VALUES)
            for _ in range(255):
                asking.info()
            with self.assertRaisesRegex(RuntimeError, "at most 256 calls"):
                asking.derive(["a"], *VALUES)

    def test_an_unknown_exercise_is_refused(self):
        with self.assertRaisesRegex(ValueError, "choose one of: wordlist, two-settings"):
            oracle.create_game("something-else")


class SameAsThePageTests(unittest.TestCase):
    """What your program can do is the same here and on the page. Both read the same table."""

    def test_every_call_is_decided_as_the_table_says(self):
        for row in FIXTURE["rules"]["calls"]:
            with self.subTest(row["method"], arguments=str(row["arguments"])[:80]):
                def recover(api, row=row):
                    # The first broken rule ends the game, even when the program catches the error.
                    with contextlib.suppress(Exception):
                        getattr(api, row["method"])(*row["arguments"])
                    return PASSPHRASE

                if row["error"] is None:
                    self.assertTrue(play(recover, plan=PLANS[ONE]).won)
                else:
                    with self.assertRaises((TypeError, ValueError, RuntimeError)) as caught:
                        play(recover, plan=PLANS[ONE])
                    self.assertIn(row["error"], str(caught.exception))

    def test_every_answer_is_decided_as_the_table_says(self):
        for row in FIXTURE["rules"]["answers"]:
            with self.subTest(str(row["answer"])[:80]):
                if row["error"] is None:
                    result = play(lambda _, answer=row["answer"]: answer, plan=PLANS[ONE])
                    self.assertEqual((result.title, result.won), (row["title"], row["title"] == "Master passphrase found"))
                else:
                    with self.assertRaises(TypeError) as caught:
                        play(lambda _, answer=row["answer"]: answer, plan=PLANS[ONE])
                    self.assertIn(row["error"], str(caught.exception))

    def test_a_program_gets_the_two_calls_and_only_a_copy_of_the_facts(self):
        def looks_inside(api):
            names = [name for name in ("info", "derive", "finish", "_plan") if hasattr(api, name)]
            self.assertEqual(names, ["info", "derive"])
            self.assertEqual(repr(api), "<oracle: derive, info>")  # these two methods and no other one
            facts = api.info()
            facts["wordlist"].clear()
            facts["stolen"][0]["password"] = "changed"
            self.assertEqual((api.info()["wordlist"], api.info()["stolen"]), (WORDLIST, [OLD._asdict()]))
            self.assertEqual(api.derive((PASSPHRASE,), *VALUES), [OLD.password])  # a tuple is a list too
            return PASSPHRASE

        self.assertTrue(play(looks_inside, plan=PLANS[ONE]).won)


class ProgramTests(unittest.TestCase):
    def test_the_solutions_win_and_the_starters_do_not(self):
        for exercise, name in FILES.items():
            result = play(program("solutions", name), exercise)
            self.assertEqual((result.won, result.title), (True, "Master passphrase found"))
            self.assertIn("made 128 guesses and used 128,000 of", result.detail)
            result = play(program("starters", name), exercise)
            self.assertEqual((result.won, result.title), (False, "No passphrase returned"))

    def test_a_passphrase_that_is_not_on_the_tested_list_is_not_found(self):
        change = '[text[::-1] for text in info["wordlist"]]'
        one = program("solutions", FILES[ONE], 'wordlist = info["wordlist"]', f"wordlist = {change}")
        two = program("solutions", FILES[TWO], 'info["wordlist"][:guesses]', f"{change}[:guesses]")
        for recover, exercise in ((one, ONE), (two, TWO)):
            result = play(recover, exercise)
            self.assertEqual((result.won, result.title), (False, "No passphrase returned"))
            self.assertIn("made 128 guesses", result.detail)

    def test_the_current_password_allows_only_one_guess(self):
        attack = program("solutions", FILES[TWO], "target = min(", "target = max(")
        self.assertNotEqual(WORDLIST[0], PASSPHRASE)
        result = play(attack, TWO, PLANS[TWO])
        self.assertEqual((result.won, result.title), (False, "No passphrase returned"))
        self.assertIn("made 1 guess and used 600,000 of", result.detail)

    def test_the_vault_uses_the_pbkdf2_of_python(self):
        with mock.patch.object(hashlib, "pbkdf2_hmac", return_value=bytes(32)) as function:
            vault.site_password("letmein", *VALUES)
        function.assert_called_once_with("sha256", b"letmein", vault.make_salt(*VALUES[:3]), 1_000, 32)

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for arguments, line in (
            (["solutions/wordlist.py"], "wordlist: 1/1 wins"),
            (["starters/wordlist.py"], "wordlist: 0/1 wins"),
            (["starters/two_settings.py"], "two-settings: 0/1 wins"),
            (["solutions/guesses_per_second.py", "--exercise", "two-settings"], "two-settings: 1/1 wins"),
        ):
            command = [sys.executable, "-B", "run_game.py", *arguments, "--trials", "1"]
            done = subprocess.run(command, capture_output=True, text=True, check=True, cwd=ROOT)
            self.assertIn(line, done.stdout)
        # The last program also measures the time of its calls.
        self.assertIn("made 129 guesses and used 728,000 of", done.stdout)
        for setting in ("600,000", "1,000"):
            self.assertRegex(done.stdout, rf"(?m)^{setting} iterations: [\d,.]+ guesses per second$")


if __name__ == "__main__":
    unittest.main()
