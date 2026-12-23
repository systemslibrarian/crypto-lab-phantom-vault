import { addNativeKitNotice } from './native-kit-notice';
import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import rateProgram from '../python/solutions/guesses_per_second.py?raw';
import twoSettingsSolution from '../python/solutions/two_settings.py?raw';
import wordlistSolution from '../python/solutions/wordlist.py?raw';
import twoSettingsStarter from '../python/starters/two_settings.py?raw';
import wordlistStarter from '../python/starters/wordlist.py?raw';
import {
  BATCH_LIMIT,
  CALL_LIMIT,
  HIGH_ITERATIONS,
  ITERATION_LIMIT,
  ITERATION_STEP,
  LOW_ITERATIONS,
  PASSWORD_LENGTH,
  WORDLIST_SIZE,
  createGuessingChallenge,
} from './challenge/passphrase-guessing';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return ""; }';

const whole = (value: number): string => value.toLocaleString('en-US');
const LOW = whole(LOW_ITERATIONS);
const HIGH = whole(HIGH_ITERATIONS);
const LIMIT = whole(ITERATION_LIMIT);
const GUESSES_LOW = whole(Math.floor(ITERATION_LIMIT / LOW_ITERATIONS));
const FACTOR = HIGH_ITERATIONS / LOW_ITERATIONS;

const SUCCESS = `Success is the share of fresh games you won. A game counts as won only when the passphrase you returned gives the stolen password again. A program that returns a passphrase from the list without a test wins about 1 game in ${WORDLIST_SIZE}, which is less than 1%. The result is about invented passphrases from a short list. It does not say how strong a real passphrase is.`;

const INPUT_HINT = 'Return the master passphrase as text (str), exactly as it is written on the wordlist. Return an empty text ("") when your program found nothing.';

const DERIVE_API = `oracle.derive(passphrases, service, username, version, iterations) takes a list of 1 to ${BATCH_LIMIT} passphrases and four public values. It returns a list with one site password for each passphrase, in the same order. The iterations must be a multiple of ${whole(ITERATION_STEP)}, from ${LOW} to ${HIGH}.`;
const RECORD_API = 'Each stolen password is a dictionary with "password", "service", "username", "version" and "iterations".';

const WORDLIST_API = `def recover(oracle) -> str. oracle.info() returns a dictionary with "wordlist" (a list of ${WORDLIST_SIZE} texts), "stolen" (a list with one stolen password) and "iteration_limit". ${RECORD_API} ${DERIVE_API}`;
const TWO_SETTINGS_API = `def recover(oracle) -> str. oracle.info() returns the same dictionary as in the first exercise, but "stolen" is a list with two stolen passwords: the current one first, then the old one. ${RECORD_API} ${DERIVE_API}`;

const BUDGET = `All calls of oracle.derive() together may use ${LIMIT} PBKDF2 iterations in one game. A call uses the number of passphrases times the number of iterations. You may also make at most ${CALL_LIMIT} calls to oracle.info() and oracle.derive() together. The iteration limit stands for the computing time of the attacker. A real attacker can use much more.`;

const NOTES = [
  'PBKDF2 repeats HMAC-SHA-256 many times, so that every guess takes more work. The number of repetitions is the number of iterations. It is the cost setting of the vault.',
  'oracle.derive() is the public derivation of the vault, which anyone can run. It does not know the master passphrase, and it does not say whether a guess is right.',
];

const COST_SOURCE = {
  href: 'https://doi.org/10.17487/RFC8018',
  label: 'RFC 8018: section 4.2 explains the iteration count and its cost for an attacker, and section 5.2 defines PBKDF2',
};

export const wordlistExercise: StudentExercise<string> = {
  id: 'vault-wordlist',
  label: 'Find the master passphrase on a wordlist',
  description:
    'An attacker has stolen one site password. The attacker also knows the service, the username, the version and the number of iterations, because none of these is secret.',
  inputHint: INPUT_HINT,
  apiHint: WORDLIST_API,
  metric: { kind: 'recovery', explanation: SUCCESS },
  card: {
    construction: `The lab’s own derivation: PBKDF2, then HMAC-DRBG, then rejection sampling. The site password has ${PASSWORD_LENGTH} characters and uses all four character classes (lowercase, uppercase, digits and symbols). This game uses ${LOW} iterations, so that a guess is fast. The exhibits above use ${HIGH}.`,
    game: `You receive the stolen password, its public values and a wordlist. The user’s master passphrase is one of the ${WORDLIST_SIZE} passphrases on the list. Find it.`,
    budget: BUDGET,
    predict: 'Before you run anything, calculate how many iterations you need to test the whole wordlist. Then predict how often your program will win.',
    notes: NOTES,
    links: [COST_SOURCE],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: wordlistStarter, apiHint: WORDLIST_API },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: wordlistSolution,
    title: 'Derive a password from every passphrase on the list',
    prediction: `Every fresh game is won: 100% success, with ${WORDLIST_SIZE} guesses.`,
    explanation: `The same passphrase and the same public values always give the same site password. So the program derives a password from every passphrase on the list and compares it with the stolen one. It does not have to reverse PBKDF2 or HMAC-DRBG, and a longer site password would not help the user. More iterations make every guess slower, but they do not stop the search. A master passphrase that is on no wordlist does stop it: the program tests the whole list, finds nothing and returns an empty text. You can see this if your program tests only half of the list. Then you win only about half of the games.`,
  },
  createGame: () => createGuessingChallenge('wordlist'),
};

export const twoSettingsExercise: StudentExercise<string> = {
  id: 'vault-two-settings',
  label: 'Two stolen passwords, two cost settings',
  description: `In this game, the vault raised its cost setting from ${LOW} to ${HIGH} iterations. The user then took the next version and got a new password. The attacker has stolen the old password and the current one.`,
  inputHint: INPUT_HINT,
  apiHint: TWO_SETTINGS_API,
  metric: { kind: 'recovery', explanation: SUCCESS },
  card: {
    construction: `The same derivation as in the first exercise. The old password was made with ${LOW} iterations. The current password was made with ${HIGH} iterations, like the passwords in the exhibits above.`,
    game: 'Find the master passphrase that gives the current password again. The user did not change the master passphrase between the two passwords.',
    budget: BUDGET,
    predict: `Before you run anything, calculate how many guesses the iteration limit allows at ${HIGH} iterations, and how many it allows at ${LOW}.`,
    notes: NOTES,
    links: [COST_SOURCE],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: twoSettingsStarter, apiHint: TWO_SETTINGS_API },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: twoSettingsSolution,
    title: 'Attack the password with the low cost setting',
    prediction: `Every fresh game is won: 100% success. A program that attacks only the current password can make one guess, so it wins about 1 game in ${WORDLIST_SIZE}.`,
    explanation: `The iteration limit allows one guess at ${HIGH} iterations and ${GUESSES_LOW} guesses at ${LOW} iterations. So you can test the whole wordlist only against the old password. Both passwords come from the same master passphrase, and so the passphrase that gives the old password also gives the current one. A higher cost setting protects only the passwords that are made with it. It does not help while an old password from the same passphrase is known. This user needs a new master passphrase, and it must be long and chosen at random, so that it is on no wordlist.`,
    extension: {
      source: UNUSED_JAVASCRIPT,
      pythonSource: rateProgram,
      title: 'Measure the guesses per second',
      prediction: `Every fresh game is won: 100% success, with ${WORDLIST_SIZE + 1} guesses.`,
      explanation: `This program also measures the time of its two calls to oracle.derive(). It prints the guesses per second at each setting, and the time that a list of 10,000,000 passphrases would take. PBKDF2 does ${FACTOR} times as much work at ${HIGH} iterations as at ${LOW}. The measured factor is different, because every guess also runs the other steps, and the page can run several guesses at the same time. A higher setting makes a long list take much longer, but an attacker with more or faster computers needs less time. The output is below the results, under “What your program printed”.`,
    },
  },
  createGame: () => createGuessingChallenge('two-settings'),
};

const QUICK_REFERENCE =
  'Keep the name <code>recover</code> and its parameter <code>oracle</code>. <code>recover(oracle)</code> returns one passphrase as text (<code>str</code>), not as bytes.';

export function mountPhantomVaultChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [wordlistExercise, twoSettingsExercise],
    kind: 'Recover',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Find the master passphrase behind a stolen site password.',
    intro:
      'In the “Break it” panel, the page tests a wordlist (a list of possible passphrases) for you. Now you write this attack yourself in Python and measure how often it works. Only the master passphrase is secret, so an attacker with one stolen password can test guesses on their own computer. The second exercise shows what changes when the vault uses more iterations, so that every guess takes more work, and what does not change.',
    rules: `Every game invents a new user, a new wordlist of ${WORDLIST_SIZE} passphrases and a master passphrase from that list. Every passphrase on the list is equally likely. You win a game when the passphrase you return gives the stolen password again, character for character. An exception, a wrong return type, a call over a limit or a timeout stops the run as an error. It is never counted as a win.`,
    runtimeHint: `Every game starts your program again from the beginning, with a new user and a new wordlist. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean. The second exercise is slower, because the page itself makes and checks a password with ${HIGH} iterations in every game. This page’s security policy (its Content Security Policy: the list of what the browser may load and run here) was changed for the Challenge: it now also lets the page run WebAssembly and scripts from blob: addresses (files the page makes for itself in memory), so that your Python can run in this page. It still blocks scripts, styles, images and data from every other site, and it still blocks eval(), which runs a piece of text as JavaScript code.`,
    traceHint: 'This shows the calls that your program made, what it received, and which passphrase was right.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        `Derive a password above with the fictional passphrase hunter2. Then press “Run the attack” in the “Break it” panel, and write down the guesses per second at ${HIGH} iterations.`,
        'Write a program that returns the first passphrase on the wordlist without a test. Predict how often it wins in 20 games, and then run 20 games.',
        'Write the attack for the first exercise. Then let your program test only the first half of the wordlist. Explain the games that you lose.',
        'In the second exercise, attack the current password first and explain the result. Then change your program so that it wins every game.',
        'Load the extended attack in the second exercise. Compare the guesses per second at both settings, and calculate how long a list of 10,000,000 passphrases takes at each of them.',
      ],
      handIn:
        'Export the result after each exercise, because one file holds only the last run. Hand in your programs, the exported files and two sentences: what a higher cost setting changes for an attacker, and what it does not change.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'phantom-vault-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'phantom-vault-challenge.json',
    onMount: (mounted) => {
      addNativeKitNotice(mounted);
      // The shared quick reference says that recover() returns bytes. In this lab it returns a text.
      for (const item of mounted.querySelectorAll('#student-python-reference li')) {
        const text = item.textContent ?? '';
        if (text.includes('returns bytes')) item.innerHTML = QUICK_REFERENCE;
        else if (text.includes('byte format on the card')) item.remove();
      }
    },
  });
}
