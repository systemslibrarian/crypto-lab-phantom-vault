def recover(oracle) -> str:
    info = oracle.info()

    # Both passwords were made from the same master passphrase, so you may attack either one.
    # Choose the one with the smallest number of iterations, because a guess costs least there.
    target = min(info["stolen"], key=lambda stolen: stolen["iterations"])

    # The iteration limit decides how many passphrases you can test.
    guesses = info["iteration_limit"] // target["iterations"]
    passphrases = info["wordlist"][:guesses]
    passwords = oracle.derive(
        passphrases, target["service"], target["username"], target["version"], target["iterations"]
    )

    for passphrase, password in zip(passphrases, passwords):
        if password == target["password"]:
            # The user kept this passphrase, so it also gives the current password.
            return passphrase

    return ""
