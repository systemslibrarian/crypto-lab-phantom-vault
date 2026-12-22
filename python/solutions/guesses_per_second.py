import time

LONG_LIST = 10_000_000  # passphrases on a longer wordlist


def recover(oracle) -> str:
    info = oracle.info()
    found = ""

    for stolen in info["stolen"]:
        # One guess is enough to measure the slow setting. The fast one gets the whole wordlist.
        passphrases = info["wordlist"][:1] if stolen["iterations"] > 1000 else info["wordlist"]

        start = time.perf_counter()
        passwords = oracle.derive(
            passphrases, stolen["service"], stolen["username"], stolen["version"], stolen["iterations"]
        )
        seconds = time.perf_counter() - start

        rate = len(passphrases) / seconds
        hours = LONG_LIST / rate / 3600
        print(f"{stolen['iterations']:,} iterations: {rate:,.1f} guesses per second")
        print(f"    {LONG_LIST:,} passphrases would take {hours:,.1f} hours")

        for passphrase, password in zip(passphrases, passwords):
            if password == stolen["password"]:
                found = passphrase

    return found
