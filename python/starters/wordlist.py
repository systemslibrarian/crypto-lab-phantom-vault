def recover(oracle) -> str:
    info = oracle.info()
    wordlist = info["wordlist"]
    stolen = info["stolen"][0]
    print("stolen password and its public values:", stolen)
    print(len(wordlist), "passphrases, the first one is", wordlist[0])

    # oracle.derive(passphrases, service, username, version, iterations) runs the vault's public
    # derivation. It returns a list with one site password for each passphrase in your list.

    # TODO: find the master passphrase that made stolen["password"].
    # For now this returns an empty text, which means "nothing found", so it wins no games.
    return ""
