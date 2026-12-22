def recover(oracle) -> str:
    info = oracle.info()
    wordlist = info["wordlist"]
    stolen = info["stolen"][0]

    # Only the passphrase is secret. So you can do what the vault does: derive a site
    # password from every passphrase on the list, with the public values of the stolen one.
    passwords = oracle.derive(
        wordlist, stolen["service"], stolen["username"], stolen["version"], stolen["iterations"]
    )

    # The same passphrase and the same public values always give the same password.
    # The passphrase that gives the stolen password again is the one you are looking for.
    for passphrase, password in zip(wordlist, passwords):
        if password == stolen["password"]:
            return passphrase

    # Every passphrase was tested, and none of them fits. This user's passphrase is not on the list.
    return ""
