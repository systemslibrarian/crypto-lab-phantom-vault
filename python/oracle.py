"""The Phantom Vault game: find the master passphrase behind a stolen site password.

Every game invents a user, a wordlist and a master passphrase from that wordlist, and derives one or
two site passwords. Your program gets the stolen passwords, their public values and the wordlist. You
win when the passphrase you return gives the stolen password again.

This file is a separate Python version of the game on the page. The derivation is in vault.py. Both
files use only the Python standard library.
"""

import re
import secrets
from collections import namedtuple
from pathlib import Path

import vault

EXERCISES = ("wordlist", "two-settings")
WORDS = tuple((Path(__file__).resolve().parent / "words.txt").read_text(encoding="utf-8").split())
SERVICES = (
    "bakery.example", "chess.example", "forum.example", "garden.example",
    "library.example", "museum.example", "radio.example", "weather.example",
)
WORDLIST_SIZE = 128
ITERATION_LIMIT = 1_000_000
LOW_ITERATIONS = 1_000
HIGH_ITERATIONS = 600_000
ITERATION_STEP = 1_000
CALL_LIMIT = 256
BATCH_LIMIT = WORDLIST_SIZE
TEXT_LIMIT = 64
MIN_VERSION, MAX_VERSION = 1, 999

Stolen = namedtuple("Stolen", "password service username version iterations")
Plan = namedtuple("Plan", "wordlist passphrase stolen")
Result = namedtuple("Result", "won title detail")


def random_wordlist():
    """A new list of different passphrases of the form word-word-00."""
    words = {}
    while len(words) < WORDLIST_SIZE:
        words[f"{secrets.choice(WORDS)}-{secrets.choice(WORDS)}-{secrets.randbelow(100):02d}"] = True
    return list(words)


def random_plan(exercise):
    """Invent one game and derive its stolen passwords. The first one is the password that you must give again."""
    wordlist = random_wordlist()
    passphrase = secrets.choice(wordlist)
    service, username = secrets.choice(SERVICES), f"reader-{secrets.token_hex(3)}"

    def steal(version, iterations):
        password = vault.site_password(passphrase, service, username, version, iterations)
        return Stolen(password, service, username, version, iterations)

    if exercise == "wordlist":
        return Plan(wordlist, passphrase, [steal(1 + secrets.randbelow(9), LOW_ITERATIONS)])
    old_version = 1 + secrets.randbelow(8)
    return Plan(wordlist, passphrase, [steal(old_version + 1, HIGH_ITERATIONS), steal(old_version, LOW_ITERATIONS)])


def gives_password(answer, target):
    """The win condition: this passphrase and the public values give the stolen password again."""
    if not answer.strip():
        return False
    return vault.site_password(answer, *target[1:]) == target.password


def judge(answer, plan, guesses, iterations):
    """Check one answer and say in plain words what happened."""
    target = plan.stolen[0]
    which = f"the stolen password for {target.service} (version {target.version}, {target.iterations:,} iterations)"
    made = f"{guesses:,} {'guess' if guesses == 1 else 'guesses'}"
    work = f"Your program made {made} and used {iterations:,} of {ITERATION_LIMIT:,} iterations."
    if gives_password(answer, target):
        return Result(True, "Master passphrase found", f"“{answer}” gives {which} again, character for character. {work}")
    right = f"The master passphrase was “{plan.passphrase}”."
    if not answer.strip():
        return Result(False, "No passphrase returned", f"Your program returned an empty text or only spaces, so it named no passphrase. {right} {work}")
    if answer not in plan.wordlist:
        return Result(False, "This text is not on the wordlist", f"“{answer}” does not give {which}. {right} {work}")
    return Result(False, "Wrong passphrase", f"“{answer}” is on the wordlist, but it does not give {which}. {right} {work}")


def is_printable(value):
    return isinstance(value, str) and re.fullmatch(r"[\x20-\x7e]*", value) is not None


def read_text(value, name):
    if not is_printable(value) or len(value) > TEXT_LIMIT or not value.strip():
        raise ValueError(f"{name} must be text with 1 to {TEXT_LIMIT} letters, digits, signs or spaces (printable ASCII), and not only spaces.")
    return value


def read_whole(value, first, last, step=1):
    """Return the whole number, or None. The page has one kind of number, so 3.0 counts as 3 here too."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not first <= value <= last or value % step:
        return None
    return int(value)


def read_derive_call(arguments):
    if len(arguments) == 1 and isinstance(arguments[0], (list, tuple)):
        arguments = arguments[0]
    if len(arguments) != 5 or not isinstance(arguments[0], (list, tuple)):
        raise TypeError("oracle.derive needs a list of passphrases and four public values: oracle.derive(passphrases, service, username, version, iterations).")
    passphrases, service, username, version, iterations = arguments
    if not 1 <= len(passphrases) <= BATCH_LIMIT:
        raise ValueError(f"oracle.derive takes 1 to {BATCH_LIMIT} passphrases in one call, and you sent {len(passphrases)}.")
    passphrases = [read_text(item, "Each passphrase") for item in passphrases]
    service, username = read_text(service, "The service"), read_text(username, "The username")
    version = read_whole(version, MIN_VERSION, MAX_VERSION)
    if version is None:
        raise ValueError(f"The version must be a whole number from {MIN_VERSION} to {MAX_VERSION}.")
    iterations = read_whole(iterations, LOW_ITERATIONS, HIGH_ITERATIONS, ITERATION_STEP)
    if iterations is None:
        raise ValueError(f"The iterations must be a multiple of {ITERATION_STEP:,}, from {LOW_ITERATIONS:,} to {HIGH_ITERATIONS:,}.")
    return passphrases, service, username, version, iterations


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, plan=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._plan = plan or random_plan(exercise)
        self._calls = 0
        self._guesses = 0
        self._iterations = 0

    def _count_call(self):
        self._calls += 1
        if self._calls > CALL_LIMIT:
            raise RuntimeError(f"This game allows at most {CALL_LIMIT} calls to its public helper oracles.")

    def info(self, *arguments):
        """The wordlist, the stolen passwords with their public values, and the iteration limit."""
        self._count_call()
        if arguments and not (len(arguments) == 1 and (arguments[0] is None or arguments[0] in ([], ()))):
            raise TypeError("Call oracle.info() with nothing between the parentheses.")
        return {
            "wordlist": list(self._plan.wordlist),
            "stolen": [dict(record._asdict()) for record in self._plan.stolen],
            "iteration_limit": ITERATION_LIMIT,
        }

    def derive(self, *arguments):
        """derive(passphrases, service, username, version, iterations): one site password for each passphrase."""
        self._count_call()
        passphrases, *public_values, iterations = read_derive_call(arguments)
        needed = len(passphrases) * iterations
        if self._iterations + needed > ITERATION_LIMIT:
            raise RuntimeError(
                f"Too many iterations: this call needs {len(passphrases)} × {iterations:,} = {needed:,} PBKDF2 iterations. "
                f"One game allows {ITERATION_LIMIT:,}, and you have {ITERATION_LIMIT - self._iterations:,} left."
            )
        self._iterations += needed
        self._guesses += len(passphrases)
        return [vault.site_password(passphrase, *public_values, iterations) for passphrase in passphrases]

    def finish(self, answer):
        if isinstance(answer, bytes):
            raise TypeError("recover(oracle) must return the passphrase as text (str), but it returned bytes. Add .decode() to turn bytes into text.")
        if not is_printable(answer) or len(answer) > TEXT_LIMIT:
            raise TypeError(f'recover(oracle) must return one passphrase as text (str) with at most {TEXT_LIMIT} printable ASCII characters. Return "" when your program found nothing.')
        return judge(answer, self._plan, self._guesses, self._iterations)


def create_game(exercise):
    return Game(exercise)
