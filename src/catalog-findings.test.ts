import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const README = await readFile(new URL('../README.md', import.meta.url), 'utf8');

test('lesson documentation scopes comparisons as observations rather than collision proof', () => {
  assert.match(README, /observations from that run, not proof/i);
  assert.match(README, /finite password spaces permit collisions/i);
  assert.match(README, /1 through 999/i);
});

test('lesson documentation separates its DRBG teaching profile from NIST conformance', () => {
  assert.match(README, /teaching profile/i);
  assert.match(README, /do not claim conformance with NIST/i);
  assert.match(README, /entropy-input, nonce, salt, or deployment profiles/i);
});

test('lesson documentation limits the passphrase estimator to printable ASCII', () => {
  assert.match(README, /printable-ASCII composition heuristic/i);
  assert.match(README, /Non-ASCII input suppresses the composition term/i);
});
