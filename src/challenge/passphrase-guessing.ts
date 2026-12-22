/**
 * Challenge game: find the master passphrase behind a stolen site password.
 *
 * Every game invents a user, a wordlist and a master passphrase from that wordlist, and derives one
 * or two passwords. The student's program gets the stolen passwords, their public values and the
 * wordlist. The answer is judged by deriving the password again. At the lab's own setting of 600,000
 * PBKDF2 iterations this is derivePassword(), unchanged. For a smaller number of iterations the same
 * functions of the lab run after PBKDF2. A test shows that both ways give the same password.
 */

import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import wordFile from '../../python/words.txt?raw';
import { buildCharset, hasRequiredCharacterClasses, mapBytesToPassword } from '../crypto/charset';
import { hmacDrbgGenerate, hmacDrbgInstantiate } from '../crypto/hmac-drbg';
import { PBKDF2_ITERATIONS } from '../crypto/pbkdf2';
import { PBKDF2_SEED_BITS } from '../crypto/seed-size';
import { derivePassword } from '../derive/pipeline';
import { MAX_VERSION, MIN_VERSION, isSupportedVersion } from '../derive/version';
import type { VaultInputs } from '../types/vault';

export type GuessingExercise = 'wordlist' | 'two-settings';

/** Each candidate is two of these words and a number from 00 to 99. The Python kit reads the same file. */
export const WORDS: readonly string[] = wordFile.trim().split(/\r?\n/);
export const WORDLIST_SIZE = 128;
/** PBKDF2 iterations in one game: passphrases times iterations, added up over all calls of derive(). */
export const ITERATION_LIMIT = 1_000_000;
/** The low cost setting. It is the smallest count that RFC 8018, section 4.2, recommends. */
export const LOW_ITERATIONS = 1_000;
/** The high cost setting is the one that the exhibits use. */
export const HIGH_ITERATIONS = PBKDF2_ITERATIONS;
/** derive() accepts every multiple of this number up to the high setting. */
export const ITERATION_STEP = 1_000;
/** Calls to info() and derive() together. */
export const CALL_LIMIT = 256;
/** Passphrases in one call of derive(): enough for the whole wordlist. */
export const BATCH_LIMIT = WORDLIST_SIZE;
export const TEXT_LIMIT = 64;
/** The length and the character classes with which the form on the page starts. */
export const PASSWORD_LENGTH = 20;
export const CHARSET = { lowercase: true, uppercase: true, digits: true, symbols: true } as const;

export const SERVICES = [
  'bakery.example', 'chess.example', 'forum.example', 'garden.example',
  'library.example', 'museum.example', 'radio.example', 'weather.example',
] as const;

/** The public values that decide a derived password, together with the secret master passphrase. */
export interface PublicValues {
  readonly service: string;
  readonly username: string;
  readonly version: number;
  readonly iterations: number;
}

export interface StolenPassword extends PublicValues {
  readonly password: string;
}

/** Everything that one game invents. The first stolen password is the one that the answer must give again. */
export interface GamePlan {
  readonly wordlist: readonly string[];
  readonly passphrase: string;
  readonly stolen: readonly [StolenPassword, ...StolenPassword[]];
}

/** What the program did with derive(). */
export interface Usage {
  readonly guesses: number;
  readonly iterations: number;
}

const encoder = new TextEncoder();
const PERSONALIZATION = encoder.encode('phantom-vault:v1');
const whole = (value: number): string => value.toLocaleString('en-US');

/** A whole number from 0 to size - 1. Every value is equally likely (size is at most 65,536). */
function randomIndex(size: number): number {
  const usable = 65_536 - (65_536 % size);
  for (;;) {
    const value = crypto.getRandomValues(new Uint16Array(1))[0]!;
    if (value < usable) return value % size;
  }
}

const pick = <T>(items: readonly T[]): T => items[randomIndex(items.length)]!;

/** A new wordlist: different passphrases of the form word-word-00. */
export function randomWordlist(): string[] {
  const list = new Set<string>();
  while (list.size < WORDLIST_SIZE) {
    list.add(`${pick(WORDS)}-${pick(WORDS)}-${String(randomIndex(100)).padStart(2, '0')}`);
  }
  return [...list];
}

/** The steps of derivePassword() after another number of PBKDF2 iterations, with the lab's own functions. */
export async function deriveWithIterations(inputs: VaultInputs, iterations: number): Promise<string> {
  const context = encoder.encode(`${inputs.service}\0${inputs.username}\0${inputs.version}`);
  const salt = new Uint8Array(await crypto.subtle.digest('SHA-256', context));
  const key = await crypto.subtle.importKey('raw', encoder.encode(inputs.masterPassphrase), 'PBKDF2', false, ['deriveBits']);
  const seed = new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, key, PBKDF2_SEED_BITS));

  let { state } = await hmacDrbgInstantiate(seed, salt, PERSONALIZATION);
  const generate = async (count: number): Promise<Uint8Array> => {
    const step = await hmacDrbgGenerate(state, count);
    state = step.state;
    return step.bytes;
  };
  const charset = buildCharset(inputs.charset);
  for (let attempt = 0; attempt < 16; attempt += 1) {
    const bytes = await generate(Math.max(inputs.length * 2, 32));
    const { password } = await mapBytesToPassword(bytes, charset, inputs.length, () => generate(Math.max(inputs.length, 32)));
    if (hasRequiredCharacterClasses(password, inputs.charset)) return password;
  }
  throw new Error('Unable to satisfy character class coverage after multiple attempts.');
}

/** One site password of the vault. */
export async function sitePassword(passphrase: string, values: PublicValues): Promise<string> {
  const inputs: VaultInputs = {
    masterPassphrase: passphrase,
    service: values.service,
    username: values.username,
    version: values.version,
    length: PASSWORD_LENGTH,
    charset: CHARSET,
  };
  if (values.iterations === PBKDF2_ITERATIONS) return (await derivePassword(inputs, () => {})).password;
  return deriveWithIterations(inputs, values.iterations);
}

/** Invent one game and derive its stolen passwords. */
export async function randomPlan(exercise: GuessingExercise): Promise<GamePlan> {
  const wordlist = randomWordlist();
  const passphrase = pick(wordlist);
  const tail = Array.from(crypto.getRandomValues(new Uint8Array(3)), (byte) => byte.toString(16).padStart(2, '0')).join('');
  const user = { service: pick(SERVICES), username: `reader-${tail}` };
  const steal = async (version: number, iterations: number): Promise<StolenPassword> => {
    const values: PublicValues = { ...user, version, iterations };
    return { password: await sitePassword(passphrase, values), ...values };
  };
  if (exercise === 'wordlist') {
    return { wordlist, passphrase, stolen: [await steal(1 + randomIndex(9), LOW_ITERATIONS)] };
  }
  const oldVersion = 1 + randomIndex(8);
  const [current, old] = await Promise.all([steal(oldVersion + 1, HIGH_ITERATIONS), steal(oldVersion, LOW_ITERATIONS)]);
  return { wordlist, passphrase, stolen: [current, old] };
}

/** The win condition: this passphrase and the public values give the stolen password again. */
export async function givesPassword(answer: string, target: StolenPassword): Promise<boolean> {
  // The vault refuses an empty passphrase and one that has only spaces, so neither can give a password.
  if (answer.trim() === '') return false;
  return (await sitePassword(answer, target)) === target.password;
}

/** Say in plain words what happened. */
export function explainAnswer(
  answer: string,
  won: boolean,
  plan: GamePlan,
  usage: Usage,
): { readonly title: string; readonly detail: string } {
  const [target] = plan.stolen;
  const which = `the stolen password for ${target.service} (version ${target.version}, ${whole(target.iterations)} iterations)`;
  const work = `Your program made ${whole(usage.guesses)} ${usage.guesses === 1 ? 'guess' : 'guesses'} and used ${whole(usage.iterations)} of ${whole(ITERATION_LIMIT)} iterations.`;
  if (won) {
    return { title: 'Master passphrase found', detail: `“${answer}” gives ${which} again, character for character. ${work}` };
  }
  const right = `The master passphrase was “${plan.passphrase}”.`;
  if (answer.trim() === '') {
    return { title: 'No passphrase returned', detail: `Your program returned an empty text or only spaces, so it named no passphrase. ${right} ${work}` };
  }
  if (!plan.wordlist.includes(answer)) {
    return { title: 'This text is not on the wordlist', detail: `“${answer}” does not give ${which}. ${right} ${work}` };
  }
  return { title: 'Wrong passphrase', detail: `“${answer}” is on the wordlist, but it does not give ${which}. ${right} ${work}` };
}

const isPrintable = (value: unknown): value is string => typeof value === 'string' && /^[\x20-\x7e]*$/.test(value);

function readText(value: unknown, name: string): string {
  if (!isPrintable(value) || value.length > TEXT_LIMIT || value.trim() === '') {
    throw new Error(`${name} must be text with 1 to ${TEXT_LIMIT} letters, digits, signs or spaces (printable ASCII), and not only spaces.`);
  }
  return value;
}

function readDeriveCall(argument: unknown): { readonly passphrases: readonly string[]; readonly values: PublicValues } {
  if (!Array.isArray(argument) || argument.length !== 5 || !Array.isArray(argument[0])) {
    throw new Error('oracle.derive needs a list of passphrases and four public values: oracle.derive(passphrases, service, username, version, iterations).');
  }
  const [list, serviceValue, usernameValue, version, iterations] = argument as [unknown[], unknown, unknown, unknown, unknown];
  if (list.length < 1 || list.length > BATCH_LIMIT) {
    throw new Error(`oracle.derive takes 1 to ${BATCH_LIMIT} passphrases in one call, and you sent ${list.length}.`);
  }
  const passphrases = list.map((item) => readText(item, 'Each passphrase'));
  const service = readText(serviceValue, 'The service');
  const username = readText(usernameValue, 'The username');
  if (typeof version !== 'number' || !isSupportedVersion(version)) {
    throw new Error(`The version must be a whole number from ${MIN_VERSION} to ${MAX_VERSION}.`);
  }
  if (typeof iterations !== 'number' || iterations < LOW_ITERATIONS || iterations > HIGH_ITERATIONS || iterations % ITERATION_STEP !== 0) {
    throw new Error(`The iterations must be a multiple of ${whole(ITERATION_STEP)}, from ${whole(LOW_ITERATIONS)} to ${whole(HIGH_ITERATIONS)}.`);
  }
  return { passphrases, values: { service, username, version, iterations } };
}

function readAnswer(raw: unknown): string {
  if (raw instanceof Uint8Array) {
    throw new Error('recover(oracle) must return the passphrase as text (str), but it returned bytes. Add .decode() to turn bytes into text.');
  }
  if (!isPrintable(raw) || raw.length > TEXT_LIMIT) {
    throw new Error(`recover(oracle) must return one passphrase as text (str) with at most ${TEXT_LIMIT} printable ASCII characters. Return "" when your program found nothing.`);
  }
  return raw;
}

export interface GuessingOptions {
  /** A fixed game for tests. Real games always invent a new one. */
  readonly plan?: GamePlan;
}

/** One fresh game for the browser Challenge. */
export async function createGuessingChallenge(
  exercise: GuessingExercise,
  options: GuessingOptions = {},
): Promise<StudentGame<string>> {
  const plan = options.plan ?? await randomPlan(exercise);
  let guesses = 0;
  let iterationsUsed = 0;

  return createBudgetedGame<string>({
    budget: 0,
    publicLimit: CALL_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return {
            wordlist: [...plan.wordlist],
            stolen: plan.stolen.map(({ password, service, username, version, iterations }) => ({ password, service, username, version, iterations })),
            iteration_limit: ITERATION_LIMIT,
          };
        },
      },
      derive: {
        counted: false,
        async run(argument: unknown): Promise<WireValue> {
          const { passphrases, values } = readDeriveCall(argument);
          const needed = passphrases.length * values.iterations;
          if (iterationsUsed + needed > ITERATION_LIMIT) {
            throw new Error(`Too many iterations: this call needs ${passphrases.length} × ${whole(values.iterations)} = ${whole(needed)} PBKDF2 iterations. One game allows ${whole(ITERATION_LIMIT)}, and you have ${whole(ITERATION_LIMIT - iterationsUsed)} left.`);
          }
          iterationsUsed += needed;
          guesses += passphrases.length;
          return Promise.all(passphrases.map((passphrase) => sitePassword(passphrase, values)));
        },
      },
    },
    parseResult: readAnswer,
    async judge(answer): Promise<KitJudgement> {
      const [target] = plan.stolen;
      const won = await givesPassword(answer, target);
      const usage: Usage = { guesses, iterations: iterationsUsed };
      return {
        won,
        ...explainAnswer(answer, won, plan, usage),
        record: {
          exercise,
          service: target.service,
          username: target.username,
          version: target.version,
          iterations: target.iterations,
          stolen_password: target.password,
          master_passphrase: plan.passphrase,
          returned_passphrase: answer,
          gives_the_stolen_password: won,
          guesses,
          iterations_used: iterationsUsed,
        },
      };
    },
  });
}
