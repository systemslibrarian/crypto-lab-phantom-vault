"""The password derivation of Phantom Vault in plain Python: the same three steps as on the page.

    master passphrase -> PBKDF2 -> HMAC-DRBG -> rejection sampling -> site password

Nothing in this file is secret. An attacker has the same code. Only the master passphrase is unknown.
It is a separate Python version for this classroom game. Do not protect real accounts with it.
"""

import hashlib
import hmac

LOWERCASE = "abcdefghijklmnopqrstuvwxyz"
UPPERCASE = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
DIGITS = "0123456789"
SYMBOLS = "!@#$%^&*()_+-=[]{}|;:,./<>?"
CLASSES = (LOWERCASE, UPPERCASE, DIGITS, SYMBOLS)
CHARSET = "".join(CLASSES)
PASSWORD_LENGTH = 20
PERSONALIZATION = b"phantom-vault:v1"


def make_salt(service, username, version):
    """The salt is public: SHA-256 of the service, the username and the version, with zero bytes between them."""
    return hashlib.sha256(f"{service}\0{username}\0{version}".encode("utf-8")).digest()


def stretch(passphrase, salt, iterations):
    """PBKDF2 with HMAC-SHA-256. More iterations make every guess slower."""
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, iterations, 32)


class HmacDrbg:
    """The HMAC_DRBG steps of SP 800-90A Rev. 1, section 10.1.2: the same seed always gives the same bytes."""

    def __init__(self, seed_material):
        self._key, self._value = bytes(32), b"\x01" * 32
        self._update(seed_material)

    def _hmac(self, data):
        return hmac.new(self._key, data, hashlib.sha256).digest()

    def _update(self, data=b""):
        self._key = self._hmac(self._value + b"\x00" + data)
        self._value = self._hmac(self._value)
        if data:
            self._key = self._hmac(self._value + b"\x01" + data)
            self._value = self._hmac(self._value)

    def generate(self, size):
        output = b""
        while len(output) < size:
            self._value = self._hmac(self._value)
            output += self._value
        self._update()
        return output[:size]


def map_to_password(generator):
    """Turn random bytes into characters. A byte of 178 or more is refused, so every character is equally likely."""
    usable = 256 // len(CHARSET) * len(CHARSET)
    password = ""
    data = generator.generate(2 * PASSWORD_LENGTH)
    while True:
        password += "".join(CHARSET[byte % len(CHARSET)] for byte in data if byte < usable)
        if len(password) >= PASSWORD_LENGTH:
            return password[:PASSWORD_LENGTH]
        data = generator.generate(32)


def site_password(passphrase, service, username, version, iterations):
    """The password for one site. It must contain a character of each class, otherwise the vault tries again."""
    salt = make_salt(service, username, version)
    generator = HmacDrbg(stretch(passphrase, salt, iterations) + salt + PERSONALIZATION)
    for _ in range(16):
        password = map_to_password(generator)
        if all(any(character in group for character in password) for group in CLASSES):
            return password
    raise ValueError("Unable to satisfy character class coverage after multiple attempts.")
