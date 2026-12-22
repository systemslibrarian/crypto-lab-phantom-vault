import { describe, expect, it, vi } from 'vitest';

import fixture from '../../python/fixtures/passphrase-guessing.json';
import { buildCharset } from '../crypto/charset';
import { hmacDrbgGenerate, hmacDrbgInstantiate } from '../crypto/hmac-drbg';
import { derivePassword } from '../derive/pipeline';
import {
  CALL_LIMIT,
  CHARSET,
  HIGH_ITERATIONS,
  ITERATION_LIMIT,
  LOW_ITERATIONS,
  PASSWORD_LENGTH,
  SERVICES,
  WORDLIST_SIZE,
  WORDS,
  createGuessingChallenge,
  deriveWithIterations,
  explainAnswer,
  givesPassword,
  randomPlan,
  randomWordlist,
  sitePassword,
  type GamePlan,
  type PublicValues,
  type StolenPassword,
} from './passphrase-guessing';

type Game = Awaited<ReturnType<typeof createGuessingChallenge>>;
interface Info { wordlist: string[]; stolen: StolenPassword[]; iteration_limit: number }

const info = async (game: Game): Promise<Info> => (await game.oracles.info!([])) as unknown as Info;
const derive = async (game: Game, ...argument: unknown[]): Promise<string[]> =>
  (await game.oracles.derive!(argument)) as string[];
const publicValues = (record: StolenPassword): unknown[] =>
  [record.service, record.username, record.version, record.iterations];

/** A stolen password from the fixture, without the working values that only the fixture needs. */
const stolen = ({ password, service, username, version, iterations }: StolenPassword): StolenPassword =>
  ({ password, service, username, version, iterations });
const current = stolen(fixture.game.current);
const old = stolen(fixture.game.old);
/** The fixture as a game. With `target: 'old'` the cheap password is the one to find. */
const fixedPlan = (target: 'old' | 'current' = 'old'): GamePlan => ({
  wordlist: fixture.game.wordlist,
  passphrase: fixture.game.passphrase,
  stolen: target === 'old' ? [old] : [current, old],
});

/** JSON has no bytes, so the shared table of calls and answers writes them as { "__bytes__": hex }. */
function readBytes(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(readBytes);
  if (value === null || typeof value !== 'object' || !('__bytes__' in value)) return value;
  return Uint8Array.from((value.__bytes__ as string).match(/../g)!, (pair) => Number.parseInt(pair, 16));
}

/** The worked solutions in TypeScript: test the wordlist against one stolen password. */
async function attack(game: Game, choose: (records: StolenPassword[]) => StolenPassword, list?: string[]): Promise<string> {
  const facts = await info(game);
  const target = choose(facts.stolen);
  const passphrases = (list ?? facts.wordlist).slice(0, Math.floor(facts.iteration_limit / target.iterations));
  const passwords = await derive(game, passphrases, ...publicValues(target));
  return passphrases[passwords.indexOf(target.password)] ?? '';
}
const cheapest = (records: StolenPassword[]): StolenPassword =>
  records.reduce((best, record) => (record.iterations < best.iterations ? record : best));

describe('the derivation', () => {
  it('uses functions of the lab that give the published PBKDF2 and HMAC_DRBG values', async () => {
    const hex = (bytes: Uint8Array): string => Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
    const bytes = (text: string): Uint8Array => Uint8Array.from(text.match(/../g)!, (pair) => Number.parseInt(pair, 16));
    for (const row of fixture.pbkdf2) {
      const encoder = new TextEncoder();
      const key = await crypto.subtle.importKey('raw', encoder.encode(row.password), 'PBKDF2', false, ['deriveBits']);
      const output = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: encoder.encode(row.salt), iterations: row.iterations }, key, 256);
      expect(hex(new Uint8Array(output))).toBe(row.output_hex);
    }
    const { entropy_hex, nonce_hex, second_output_hex } = fixture.hmac_drbg;
    const { state } = await hmacDrbgInstantiate(bytes(entropy_hex), bytes(nonce_hex), new Uint8Array(0));
    const first = await hmacDrbgGenerate(state, second_output_hex.length / 2);
    expect(hex((await hmacDrbgGenerate(first.state, second_output_hex.length / 2)).bytes)).toBe(second_output_hex);
  });

  it('gives the passwords that OpenSSL gives, also when the vault needs more bytes or a new attempt', async () => {
    expect(fixture.derivations.some((row) => row.attempts > 2)).toBe(true);
    expect(fixture.derivations.some((row) => row.extra_requests > 0)).toBe(true);
    for (const row of [...fixture.derivations, fixture.game.old, fixture.game.current]) {
      expect(await sitePassword(row.passphrase, row), row.passphrase).toBe(row.password);
    }
  });

  it('gives the same password as derivePassword() when it uses the iterations of the exhibits', async () => {
    const rows = [
      { masterPassphrase: 'correct horse battery staple', service: 'github.com', username: 'you@example.com', version: 1, length: 20, charset: CHARSET },
      { masterPassphrase: ' p ', service: '', username: '', version: 999, length: 64, charset: { ...CHARSET, symbols: false } },
      { masterPassphrase: 'hunter2', service: 'forum.example', username: 'reader', version: 7, length: 8, charset: CHARSET },
    ];
    for (const inputs of rows) {
      expect(await deriveWithIterations(inputs, HIGH_ITERATIONS)).toBe((await derivePassword(inputs, () => {})).password);
    }
  }, 30_000);
});

describe('one game', () => {
  it('pins the limits and the two cost settings', () => {
    expect([WORDLIST_SIZE, ITERATION_LIMIT, LOW_ITERATIONS, HIGH_ITERATIONS, CALL_LIMIT, PASSWORD_LENGTH])
      .toEqual([128, 1_000_000, 1_000, 600_000, 256, 20]);
    expect(Math.floor(ITERATION_LIMIT / LOW_ITERATIONS)).toBeGreaterThanOrEqual(WORDLIST_SIZE);
    expect(Math.floor(ITERATION_LIMIT / HIGH_ITERATIONS)).toBe(1);
    expect(buildCharset(CHARSET)).toHaveLength(89);
    expect(new Set(WORDS).size).toBe(32);
    expect(WORDS.every((word) => /^[a-z]+$/.test(word))).toBe(true);
    expect(new Set(SERVICES).size).toBe(8);
    expect(SERVICES.every((service) => service.endsWith('.example'))).toBe(true);
  });

  it('gives the program the wordlist, the stolen passwords and the limit, and nothing else', async () => {
    const game = await createGuessingChallenge('two-settings', { plan: fixedPlan('current') });
    expect(Object.keys(game.oracles)).toEqual(['info', 'derive']);
    expect(await info(game)).toEqual({ wordlist: fixture.game.wordlist, stolen: [current, old], iteration_limit: 1_000_000 });
    const one = await info(await createGuessingChallenge('wordlist', { plan: fixedPlan() }));
    expect(one).toEqual({ wordlist: fixture.game.wordlist, stolen: [old], iteration_limit: 1_000_000 });
  });

  it('is won by testing the wordlist, and lost when the passphrase is not on the list that is tested', async () => {
    for (let round = 0; round < 3; round += 1) {
      const game = await createGuessingChallenge('wordlist');
      const outcome = await game.finish(game.parseResult(await attack(game, cheapest)));
      expect(outcome).toMatchObject({ won: true, title: 'Master passphrase found' });

      const control = await createGuessingChallenge('wordlist');
      const list = (await info(control)).wordlist.map((text) => [...text].reverse().join(''));
      const nothing = await attack(control, cheapest, list);
      expect(nothing).toBe('');
      expect(await control.finish(control.parseResult(nothing))).toMatchObject({ won: false, title: 'No passphrase returned' });
    }
  });

  it('is won through the old password, and the same work buys one guess at the current one', async () => {
    const game = await createGuessingChallenge('two-settings');
    const facts = await info(game);
    expect(cheapest(facts.stolen)).toBe(facts.stolen[1]);
    const outcome = await game.finish(await attack(game, cheapest));
    expect(outcome).toMatchObject({ won: true, record: { iterations: HIGH_ITERATIONS, guesses: 128, iterations_used: 128_000 } });

    // The fixture's passphrase is not the first one, so the single affordable guess misses.
    const control = await createGuessingChallenge('two-settings', { plan: fixedPlan('current') });
    expect(fixture.game.wordlist[0]).not.toBe(fixture.game.passphrase);
    const answer = await attack(control, (records) => records[0]!);
    expect(answer).toBe('');
    expect(await control.finish(answer)).toMatchObject({ won: false, record: { guesses: 1, iterations_used: 600_000 } });
  }, 30_000);
});

describe('fresh choices', () => {
  it('makes a new list of different passphrases for every game', () => {
    const first = randomWordlist();
    const second = randomWordlist();
    for (const list of [first, second]) {
      expect(new Set(list).size).toBe(WORDLIST_SIZE);
      for (const text of list) {
        const [, left, right] = /^([a-z]+)-([a-z]+)-\d{2}$/.exec(text)!;
        expect(WORDS).toContain(left);
        expect(WORDS).toContain(right);
      }
    }
    expect(first.filter((text) => second.includes(text)).length).toBeLessThan(10);
    // Both words and the number change inside one list.
    for (const part of [0, 1, 2]) expect(new Set(first.map((text) => text.split('-')[part])).size).toBeGreaterThan(15);
  });

  it('chooses the passphrase, the service, the user and the version anew', async () => {
    const plans = await Promise.all(Array.from({ length: 80 }, () => randomPlan('wordlist')));
    const places = plans.map((plan) => plan.wordlist.indexOf(plan.passphrase));
    expect(Math.min(...places)).toBeGreaterThanOrEqual(0);
    // 80 places from 128: fewer than 40 different ones, or none in one half, practically never happens.
    expect(new Set(places).size).toBeGreaterThan(40);
    expect(places.some((place) => place < 64) && places.some((place) => place >= 64)).toBe(true);
    const targets = plans.map((plan) => plan.stolen[0]);
    expect(new Set(targets.map((target) => target.service)).size).toBeGreaterThan(4);
    expect(new Set(targets.map((target) => target.username)).size).toBeGreaterThan(75);
    expect(targets.every((target) => /^reader-[0-9a-f]{6}$/.test(target.username))).toBe(true);
    const versions = targets.map((target) => target.version);
    expect(new Set(versions).size).toBeGreaterThan(5);
    expect(Math.min(...versions)).toBeGreaterThanOrEqual(1);
    expect(Math.max(...versions)).toBeLessThanOrEqual(9);
    expect(plans.every((plan) => plan.stolen.length === 1 && plan.stolen[0].iterations === LOW_ITERATIONS)).toBe(true);
  }, 30_000);

  it('makes two passwords of one user, and the current one has the next version and the high setting', async () => {
    const plans = await Promise.all([randomPlan('two-settings'), randomPlan('two-settings'), randomPlan('two-settings'), randomPlan('two-settings')]);
    for (const { stolen: records, passphrase } of plans) {
      expect(records.map((record) => record.iterations)).toEqual([HIGH_ITERATIONS, LOW_ITERATIONS]);
      const [now, before] = records as unknown as [StolenPassword, StolenPassword];
      expect([now.service, now.username]).toEqual([before.service, before.username]);
      expect(now.version).toBe(before.version + 1);
      expect(await givesPassword(passphrase, before)).toBe(true);
      expect(await givesPassword(passphrase, now)).toBe(true);
    }
    expect(new Set(plans.map((plan) => plan.stolen[0].username)).size).toBe(4);
  }, 30_000);

  it('chooses the versions of the two passwords anew', async () => {
    // PBKDF2 is replaced here, because only the public values matter. 150 games leave out one of the
    // eight old versions in fewer than 1 of 10 million runs.
    const stretch = vi.spyOn(crypto.subtle, 'deriveBits').mockImplementation(async () => new ArrayBuffer(32));
    try {
      const plans = await Promise.all(Array.from({ length: 150 }, () => randomPlan('two-settings')));
      const versions = plans.map((plan) => plan.stolen.map((record) => record.version).join(' after '));
      expect([...new Set(versions)].sort()).toEqual([1, 2, 3, 4, 5, 6, 7, 8].map((old) => `${old + 1} after ${old}`));
    } finally {
      stretch.mockRestore();
    }
  }, 30_000);
});

describe('the verdict', () => {
  it('needs the exact passphrase: every public value and every character of the password counts', async () => {
    const right = fixture.game.passphrase;
    expect(await givesPassword(right, old)).toBe(true);
    for (const answer of ['', '   ', ` ${right}`, `${right} `, right.toUpperCase(), right.slice(0, -1), fixture.game.wordlist[0]!]) {
      expect(await givesPassword(answer, old), JSON.stringify(answer)).toBe(false);
    }
    // derivePassword() refuses only spaces with an error. As an answer, spaces are a loss, not an error.
    expect(await givesPassword('   ', current)).toBe(false);
    const changes: Partial<StolenPassword>[] = [
      { service: 'forum.example' }, { username: 'reader-0c4f7f' }, { version: 6 }, { iterations: 2_000 },
      { password: `${old.password.slice(0, -1)}!` }, { password: old.password.toLowerCase() },
    ];
    for (const change of changes) {
      expect(await givesPassword(right, { ...old, ...change }), JSON.stringify(change)).toBe(false);
    }
  });

  it('judges the current password, not the old one', async () => {
    // Here the old password came from another passphrase. In a real game both come from the same one.
    const other = fixture.game.wordlist[3]!;
    const plan: GamePlan = { ...fixedPlan('current'), stolen: [current, { ...old, password: await sitePassword(other, old) }] };
    const verdict = async (answer: string): Promise<boolean> =>
      (await (await createGuessingChallenge('two-settings', { plan })).finish(answer)).won;
    expect(await verdict(fixture.game.passphrase)).toBe(true);
    expect(await verdict(other)).toBe(false);
  }, 30_000);

  it('explains every result in plain words', () => {
    const say = (answer: string, won: boolean, usage = { guesses: 128, iterations: 128_000 }) =>
      explainAnswer(answer, won, fixedPlan(), usage);
    const which = 'the stolen password for library.example (version 5, 1,000 iterations)';
    const right = 'The master passphrase was “quartz-otter-35”.';
    const work = 'Your program made 128 guesses and used 128,000 of 1,000,000 iterations.';
    expect(say('quartz-otter-35', true)).toEqual({
      title: 'Master passphrase found',
      detail: `“quartz-otter-35” gives ${which} again, character for character. ${work}`,
    });
    for (const nothing of ['', '  ']) {
      expect(say(nothing, false)).toEqual({
        title: 'No passphrase returned',
        detail: `Your program returned an empty text or only spaces, so it named no passphrase. ${right} ${work}`,
      });
    }
    expect(say('letmein', false)).toEqual({
      title: 'This text is not on the wordlist',
      detail: `“letmein” does not give ${which}. ${right} ${work}`,
    });
    const wrong = fixture.game.wordlist[0]!;
    expect(say(wrong, false, { guesses: 1, iterations: 1_000 })).toEqual({
      title: 'Wrong passphrase',
      detail: `“${wrong}” is on the wordlist, but it does not give ${which}. ${right} Your program made 1 guess and used 1,000 of 1,000,000 iterations.`,
    });
  });

  it('records what was asked, what was right and how much work it took', async () => {
    const game = await createGuessingChallenge('wordlist', { plan: fixedPlan() });
    await derive(game, fixture.game.wordlist.slice(0, 5), ...publicValues(old));
    await derive(game, ['letmein'], ...publicValues({ ...old, iterations: 3_000 }));
    const outcome = await game.finish('letmein');
    expect(outcome).toMatchObject({ won: false, title: 'This text is not on the wordlist' });
    expect(outcome.record).toEqual({
      exercise: 'wordlist',
      service: 'library.example',
      username: 'reader-0c4f7e',
      version: 5,
      iterations: 1_000,
      stolen_password: old.password,
      master_passphrase: 'quartz-otter-35',
      returned_passphrase: 'letmein',
      gives_the_stolen_password: false,
      guesses: 6,
      iterations_used: 8_000,
    });
    expect(outcome.queries.map((entry) => entry.method)).toEqual(['derive (public)', 'derive (public)']);
  });
});

describe('the rules', () => {
  const values: PublicValues = old;
  const row = [values.service, values.username, values.version, values.iterations];
  const open = (): Promise<Game> => createGuessingChallenge('wordlist', { plan: fixedPlan() });

  it('decides every call and every answer as the shared table says', async () => {
    for (const row of fixture.rules.calls) {
      const game = await open();
      const argument = readBytes(row.arguments.length === 1 ? row.arguments[0] : row.arguments);
      const call = game.oracles[row.method as 'info' | 'derive']!(argument);
      const label = JSON.stringify(row).slice(0, 120);
      if (row.error === null) await expect(call, label).resolves.toBeTruthy();
      else {
        await expect(call, label).rejects.toThrow(row.error);
        await expect(game.oracles.info!([]), 'the game has ended').rejects.toThrow('This game has ended');
      }
    }
    for (const row of fixture.rules.answers) {
      const game = await open();
      const answer = readBytes(row.answer);
      if (row.error === null) {
        const { title, won } = await game.finish(game.parseResult(answer));
        expect([title, won], JSON.stringify(answer)).toEqual([row.title, row.title === 'Master passphrase found']);
      } else expect(() => game.parseResult(answer), JSON.stringify(answer)).toThrow(row.error);
    }
  }, 30_000);

  it('accepts the largest call and the longest text', async () => {
    const game = await open();
    expect(await derive(game, Array(128).fill('x'.repeat(64)), ...row)).toHaveLength(128);
    expect(await derive(game, ['~ '], 's'.repeat(64), '!', 999, 2_000)).toHaveLength(1);
    expect(await derive(game, ['letmein'], ...row)).toEqual([await sitePassword('letmein', values)]);
  });

  it('allows 1,000,000 iterations in one game, and refuses a larger call before it does any work', async () => {
    const game = await open();
    const [service, username, version] = row;
    await derive(game, ['a', 'b'], service, username, version, 400_000);
    await derive(game, Array(100).fill('a'), service, username, version, 2_000);
    await expect(derive(game, ['a'], service, username, version, 1_000)).rejects.toThrow(
      'Too many iterations: this call needs 1 × 1,000 = 1,000 PBKDF2 iterations. One game allows 1,000,000, and you have 0 left.',
    );
    const started = performance.now();
    await expect(derive(await open(), Array(128).fill('a'), service, username, version, 600_000)).rejects.toThrow(
      'this call needs 128 × 600,000 = 76,800,000 PBKDF2 iterations. One game allows 1,000,000, and you have 1,000,000 left.',
    );
    expect(performance.now() - started).toBeLessThan(5_000);
  }, 30_000);

  it('allows 256 calls to both methods together', async () => {
    const game = await open();
    await derive(game, ['a'], ...row);
    for (let call = 1; call < 256; call += 1) await info(game);
    await expect(info(game)).rejects.toThrow('at most 256 calls');
  });
});
