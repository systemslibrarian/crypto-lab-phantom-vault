def recover(oracle) -> str:
    info = oracle.info()
    wordlist = info["wordlist"]
    current, old = info["stolen"]
    print("current password:", current)
    print("old password:", old)
    print("iterations allowed in one game:", info["iteration_limit"])

    # oracle.derive(passphrases, service, username, version, iterations) works as in the first
    # exercise. One call uses len(passphrases) * iterations of the iterations that are allowed.

    # TODO: find the master passphrase that made current["password"].
    # For now this returns an empty text, which means "nothing found", so it wins no games.
    return ""
