# Phantom Vault Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-phantom-vault/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

Run only your own or trusted Python files. The native runner executes the selected file with your
local account’s permissions, including access to files and the network available to that account.

## Start here

1. Open `starters/wordlist.py` and read it. It already asks for the stolen password and prints it.
2. Run it. It returns an empty text, which means "nothing found", so it wins no games yet.

   ```sh
   python3 run_game.py starters/wordlist.py
   ```

3. Change the program until it wins. Then continue with `starters/two_settings.py`.

On Windows, type `py` instead of `python3`.

## The two exercises

| File | Your program receives | It must return |
| --- | --- | --- |
| `wordlist.py` | one stolen site password, made with 1,000 iterations | the master passphrase of the user |
| `two_settings.py` | two stolen site passwords of one user: the current one (600,000 iterations) and an old one (1,000 iterations) | the master passphrase that gives the current password |

Every game invents a new user, a new wordlist of 128 passphrases and a master passphrase from that list.
Every passphrase on the list is equally likely. In the second exercise, both passwords come from the same
master passphrase.

Return the passphrase as text (`str`, not bytes), exactly as it is written on the list. You win when this
passphrase gives the stolen password again, character for character. A passphrase from the list without a
test is right in about 1 game out of 128.

## The oracle

| Call | What it does |
| --- | --- |
| `oracle.info()` | returns a dictionary with `"wordlist"`, `"stolen"` and `"iteration_limit"`. |
| `oracle.derive(passphrases, service, username, version, iterations)` | returns a list with one site password for each passphrase in your list, in the same order. |

`"stolen"` is a list of dictionaries with `"password"`, `"service"`, `"username"`, `"version"` and
`"iterations"`. In the second exercise the current password comes first.

`oracle.derive` is the public derivation of the vault, which anyone can run. It does not know the master
passphrase, and it does not say whether a guess is right. You can read all of it in `vault.py`: PBKDF2, then
HMAC-DRBG, then rejection sampling, which chooses the 20 characters of the password. PBKDF2 repeats
HMAC-SHA-256 many times, so that every guess takes more work. The number of repetitions is the number of
iterations. It is the cost setting of the vault.

The limits of one game:

- All calls of `oracle.derive` together may use 1,000,000 PBKDF2 iterations. A call uses the number of
  passphrases times the number of iterations.
- One call takes 1 to 128 passphrases. The iterations must be a multiple of 1,000, from 1,000 to 600,000.
- You may make at most 256 calls to `oracle.info` and `oracle.derive` together.

The iteration limit is a rule of the game. It stands for the computing time of the attacker. Python can
compute PBKDF2 without the oracle, and then nothing counts your iterations. Use `oracle.derive`, so that
your result means the same as on the page.

A call that breaks a rule ends the game as an error, as on the page, even when your program catches the
error.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

Your program runs in a separate Python process. The runner keeps the game state and exposes the
oracle methods through the classroom interface. The file you select still runs with your local
account’s permissions, including its access to files and the network. Run only your own or
trusted Python files.

Your program may use 4 seconds for each game. An error, a broken rule or more time than that ends
the whole run. Stopped games are excluded from the win and loss counts.

## What is in the kit

- `starters/`: programs for you to finish.
- `solutions/`: one worked answer for each exercise. Try it yourself first. A third program measures the
  guesses per second at both settings:

  ```sh
  python3 run_game.py solutions/guesses_per_second.py --exercise two-settings --trials 1
  ```

- `words.txt`: the 32 words of the invented passphrases.
- `vault.py`: the derivation of the vault in plain Python.
- `oracle.py`: the stolen passwords and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: small helper functions. You do not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

This code is for the game only. Do not protect real accounts with it. The kit never uses a network.
