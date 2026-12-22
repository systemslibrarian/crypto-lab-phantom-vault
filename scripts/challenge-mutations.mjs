/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/passphrase-guessing.ts';
export const testFile = 'src/challenge/passphrase-guessing.test.ts';

const derivation = 'gives the passwords that OpenSSL gives, also when the vault needs more bytes or a new attempt';
const solved = 'is won by testing the wordlist, and lost when the passphrase is not on the list that is tested';
const contract = 'pins the limits and the two cost settings';
const disclosed = 'gives the program the wordlist, the stolen passwords and the limit, and nothing else';
const list = 'makes a new list of different passphrases for every game';
const fresh = 'chooses the passphrase, the service, the user and the version anew';
const versions = 'chooses the versions of the two passwords anew';
const pair = 'makes two passwords of one user, and the current one has the next version and the high setting';
const verdict = 'needs the exact passphrase: every public value and every character of the password counts';
const current = 'judges the current password, not the old one';
const words = 'explains every result in plain words';
const record = 'records what was asked, what was right and how much work it took';
const table = 'decides every call and every answer as the shared table says';
const largest = 'accepts the largest call and the longest text';
const iterations = 'allows 1,000,000 iterations in one game, and refuses a larger call before it does any work';
const calls = 'allows 256 calls to both methods together';

export const mutations = [
  // The win condition: the returned passphrase and the public values give the stolen password again.
  { name: 'every passphrase wins', owner: verdict,
    before: 'return (await sitePassword(answer, target)) === target.password;',
    after: 'return (await sitePassword(answer, target)).length === target.password.length;' },
  { name: 'only the first characters of the password are compared', owner: verdict,
    before: 'return (await sitePassword(answer, target)) === target.password;',
    after: 'return target.password.startsWith((await sitePassword(answer, target)).slice(0, 19));' },
  { name: 'capital and small letters in the password are the same', owner: verdict,
    before: 'return (await sitePassword(answer, target)) === target.password;',
    after: 'return (await sitePassword(answer, target)).toLowerCase() === target.password.toLowerCase();' },
  { name: 'spaces around the returned passphrase are removed', owner: verdict,
    before: 'return (await sitePassword(answer, target)) === target.password;',
    after: 'return (await sitePassword(answer.trim(), target)) === target.password;' },
  { name: 'an empty answer wins', owner: verdict,
    before: "if (answer.trim() === '') return false;\n  return", after: "if (answer.trim() === '') return true;\n  return" },
  { name: 'an answer with only spaces stops the game', owner: verdict,
    before: "if (answer.trim() === '') return false;\n  return", after: "if (answer === '') return false;\n  return" },
  { name: 'the username does not count', owner: verdict,
    before: '    username: values.username,\n    version', after: "    username: 'reader-0c4f7e',\n    version" },
  { name: 'the service does not count', owner: verdict,
    before: '    service: values.service,\n    username', after: "    service: 'library.example',\n    username" },
  { name: 'the version does not count', owner: verdict,
    before: '    version: values.version,\n    length', after: '    version: 5,\n    length' },
  { name: 'the number of iterations does not count', owner: verdict,
    before: 'return deriveWithIterations(inputs, values.iterations);', after: 'return deriveWithIterations(inputs, LOW_ITERATIONS);' },
  { name: 'the old password decides', owner: current,
    before: 'const [target] = plan.stolen;\n      const won', after: 'const target = plan.stolen[plan.stolen.length - 1]!;\n      const won' },
  { name: 'every text from the wordlist wins', owner: current,
    before: 'const won = await givesPassword(answer, target);', after: 'const won = plan.wordlist.includes(answer);' },

  // The derivation behind both the oracle and the verdict.
  { name: 'the salt leaves out the version', owner: derivation,
    before: '\\0${inputs.username}\\0${inputs.version}`', after: '\\0${inputs.username}\\0`' },
  { name: 'the generator starts without the name of the vault', owner: derivation,
    before: "encoder.encode('phantom-vault:v1')", after: "encoder.encode('')" },
  { name: 'the generator repeats its first bytes', owner: derivation,
    before: '    state = step.state;\n', after: '    if (count < 0) state = step.state;\n' },
  { name: 'a password without all four classes is accepted', owner: derivation,
    before: 'if (hasRequiredCharacterClasses(password, inputs.charset)) return password;', after: 'if (hasRequiredCharacterClasses(password, inputs.charset) || attempt >= 0) return password;' },
  { name: 'refused bytes are replaced by the bytes that were used before', owner: derivation,
    before: '() => generate(Math.max(inputs.length, 32))', after: '() => Promise.resolve(bytes)' },
  { name: 'the vault asks for fewer random bytes', owner: derivation,
    before: 'generate(Math.max(inputs.length * 2, 32))', after: 'generate(Math.max(inputs.length, 32))' },
  { name: 'derive() uses the first passphrase for the whole list', owner: solved,
    before: 'passphrases.map((passphrase) => sitePassword(passphrase, values))', after: 'passphrases.map(() => sitePassword(passphrases[0]!, values))' },

  // The limits.
  { name: 'the wordlist is shorter', owner: contract, before: 'WORDLIST_SIZE = 128;', after: 'WORDLIST_SIZE = 64;' },
  { name: 'the iteration limit allows many guesses at the high setting', owner: contract,
    before: 'ITERATION_LIMIT = 1_000_000;', after: 'ITERATION_LIMIT = 100_000_000;' },
  { name: 'the low setting is higher', owner: contract, before: 'LOW_ITERATIONS = 1_000;', after: 'LOW_ITERATIONS = 2_000;' },
  { name: 'the high setting is not the one of the exhibits', owner: contract,
    before: 'HIGH_ITERATIONS = PBKDF2_ITERATIONS;', after: 'HIGH_ITERATIONS = 300_000;' },
  { name: 'the call limit is doubled', owner: contract, before: 'CALL_LIMIT = 256;', after: 'CALL_LIMIT = 512;' },
  { name: 'calls are not limited', owner: calls, before: 'publicLimit: CALL_LIMIT,', after: 'publicLimit: 4_096,' },
  { name: 'iterations are not limited', owner: iterations,
    before: 'if (iterationsUsed + needed > ITERATION_LIMIT) {', after: 'if (needed > ITERATION_LIMIT * 100) {' },
  { name: 'only one call at a time is compared with the iteration limit', owner: iterations,
    before: 'if (iterationsUsed + needed > ITERATION_LIMIT) {', after: 'if (needed > ITERATION_LIMIT) {' },
  { name: 'the last allowed iteration is refused', owner: iterations,
    before: 'if (iterationsUsed + needed > ITERATION_LIMIT) {', after: 'if (iterationsUsed + needed >= ITERATION_LIMIT) {' },
  { name: 'a call counts one guess, not one for each passphrase', owner: iterations,
    before: 'const needed = passphrases.length * values.iterations;', after: 'const needed = values.iterations;' },
  { name: 'a longer list is accepted', owner: table,
    before: 'list.length > BATCH_LIMIT)', after: 'list.length > BATCH_LIMIT + 1)' },
  { name: 'the whole wordlist does not fit into one call', owner: largest,
    before: 'list.length > BATCH_LIMIT)', after: 'list.length >= BATCH_LIMIT)' },
  { name: 'an empty list is accepted', owner: table, before: 'if (list.length < 1 ||', after: 'if (list.length < 0 ||' },

  // Fresh random values.
  { name: 'every game has the same wordlist', owner: list,
    before: '  while (list.size < WORDLIST_SIZE) {\n',
    after: "  for (let i = 0; i < WORDLIST_SIZE; i += 1) list.add(`${WORDS[i % 32]!}-${WORDS[(i * 7) % 32]!}-${String(i % 100).padStart(2, '0')}`);\n  while (list.size < WORDLIST_SIZE) {\n" },
  { name: 'the wordlist may hold a passphrase twice', owner: list,
    before: 'return [...list];', after: 'return [...list].map((text, index, all) => (index === 1 ? all[0]! : text));' },
  { name: 'the number at the end of a passphrase is below 10', owner: list,
    before: 'String(randomIndex(100))', after: 'String(randomIndex(10))' },
  { name: 'the old version is always the same', owner: versions, before: 'const oldVersion = 1 + randomIndex(8);', after: 'const oldVersion = 1;' },
  { name: 'the master passphrase is always the first one', owner: fresh,
    before: 'const passphrase = pick(wordlist);', after: 'const passphrase = wordlist[0]!;' },
  { name: 'the master passphrase comes from the first half of the list', owner: fresh,
    before: 'const passphrase = pick(wordlist);', after: 'const passphrase = pick(wordlist.slice(0, 64));' },
  { name: 'the master passphrase is not on the list', owner: fresh,
    before: 'const passphrase = pick(wordlist);', after: 'const passphrase = `${pick(wordlist)}x`;' },
  { name: 'the service is always the same', owner: fresh, before: 'service: pick(SERVICES),', after: 'service: SERVICES[0],' },
  { name: 'the username is always the same', owner: fresh, before: 'username: `reader-${tail}`', after: "username: `reader-${tail && '0c4f7e'}`" },
  { name: 'the version of the one password is always the same', owner: fresh, before: 'steal(1 + randomIndex(9), LOW_ITERATIONS)', after: 'steal(1, LOW_ITERATIONS)' },
  { name: 'the first exercise uses the high setting', owner: fresh, before: 'steal(1 + randomIndex(9), LOW_ITERATIONS)', after: 'steal(1 + randomIndex(9), 10 * LOW_ITERATIONS)' },
  { name: 'the current password uses the low setting', owner: pair, before: 'steal(oldVersion + 1, HIGH_ITERATIONS)', after: 'steal(oldVersion + 1, LOW_ITERATIONS)' },
  { name: 'both passwords have the same version', owner: pair, before: 'steal(oldVersion + 1, HIGH_ITERATIONS)', after: 'steal(oldVersion, HIGH_ITERATIONS)' },
  { name: 'the old password uses the high setting', owner: pair, before: 'steal(oldVersion, LOW_ITERATIONS)', after: 'steal(oldVersion, HIGH_ITERATIONS)' },
  { name: 'the old password comes first', owner: pair, before: 'stolen: [current, old] };', after: 'stolen: [old, current] };' },

  // What info() discloses.
  { name: 'info() leaves out the last passphrase', owner: disclosed, before: 'wordlist: [...plan.wordlist],', after: 'wordlist: plan.wordlist.slice(0, -1),' },
  { name: 'info() gives only one stolen password', owner: disclosed, before: 'stolen: plan.stolen.map(', after: 'stolen: plan.stolen.slice(0, 1).map(' },
  { name: 'info() gives the master passphrase', owner: disclosed, before: 'iteration_limit: ITERATION_LIMIT,', after: 'iteration_limit: ITERATION_LIMIT, passphrase: plan.passphrase,' },
  { name: 'info() leaves out the iteration limit', owner: disclosed, before: 'iteration_limit: ITERATION_LIMIT,', after: '' },

  // Reading a call and an answer.
  { name: 'info() accepts an argument', owner: table, before: 'if (!empty) throw', after: 'if (!empty && argument === 1) throw' },
  { name: 'a call with too few or too many values is accepted', owner: table, before: 'argument.length !== 5 ||', after: 'argument.length < 5 ||' },
  { name: 'one text is accepted in place of the list', owner: table,
    before: '|| !Array.isArray(argument[0])) {', after: "|| (typeof argument[0] !== 'string' && !Array.isArray(argument[0]))) {" },
  { name: 'characters outside printable ASCII are accepted', owner: table, before: '/^[\\x20-\\x7e]*$/', after: '/^[\\x20-\\xff]*$/' },
  { name: 'a line break at the end is accepted', owner: table, before: '/^[\\x20-\\x7e]*$/', after: '/^[\\x20-\\x7e]*\\n?$/' },
  { name: 'only spaces are accepted as a passphrase', owner: table, before: "value.length > TEXT_LIMIT || value.trim() === '')", after: "value.length > TEXT_LIMIT || value === '')" },
  { name: 'a longer text is accepted in a call', owner: table, before: "!isPrintable(value) || value.length > TEXT_LIMIT ||", after: '!isPrintable(value) || value.length > TEXT_LIMIT + 1 ||' },
  { name: 'only the first passphrase is checked', owner: table,
    before: "list.map((item) => readText(item, 'Each passphrase'))", after: "list.map((item, index) => (index ? String(item) : readText(item, 'Each passphrase')))" },
  { name: 'the service is not checked', owner: table, before: "readText(serviceValue, 'The service')", after: 'String(serviceValue)' },
  { name: 'the username is not checked', owner: table, before: "readText(usernameValue, 'The username')", after: 'String(usernameValue)' },
  { name: 'every version is accepted', owner: table, before: "typeof version !== 'number' || !isSupportedVersion(version)", after: "typeof version !== 'number'" },
  { name: 'fewer iterations are accepted', owner: table, before: 'iterations < LOW_ITERATIONS ||', after: 'iterations < 0 ||' },
  { name: 'more iterations are accepted', owner: table, before: 'iterations > HIGH_ITERATIONS ||', after: 'iterations > 2 * HIGH_ITERATIONS ||' },
  { name: 'any number of iterations between the settings is accepted', owner: table, before: ' || iterations % ITERATION_STEP !== 0) {', after: ') {' },
  { name: 'a longer answer is accepted', owner: table, before: 'raw.length > TEXT_LIMIT) {', after: 'raw.length > TEXT_LIMIT + 1) {' },
  { name: 'bytes get no advice', owner: table, before: 'if (raw instanceof Uint8Array) {', after: 'if (raw === undefined) {' },

  // What the student reads after a game.
  { name: 'a text outside the list is called a wrong passphrase', owner: words, before: 'if (!plan.wordlist.includes(answer)) {', after: 'if (answer.length > 64) {' },
  { name: 'the result hides the right passphrase', owner: words, before: 'was “${plan.passphrase}”.', after: 'was “${answer}”.' },
  { name: 'the record says that every answer is right', owner: record, before: 'gives_the_stolen_password: won,', after: 'gives_the_stolen_password: true,' },
  { name: 'the record names the returned text as the master passphrase', owner: record, before: 'master_passphrase: plan.passphrase,', after: 'master_passphrase: answer,' },
  { name: 'guesses are not counted', owner: record, before: 'guesses += passphrases.length;', after: 'guesses += 1;' },
];
