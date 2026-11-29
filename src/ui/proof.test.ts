import { test } from 'node:test';
import assert from 'node:assert/strict';
import { JSDOM } from 'jsdom';

import type { VaultInputs } from '../types/vault';

const dom = new JSDOM('<!doctype html><html><body></body></html>');
(globalThis as unknown as { document: Document }).document = dom.window.document;

const { createProof } = await import('./proof');

const INPUTS: VaultInputs = {
  masterPassphrase: 'correct horse battery staple',
  service: 'example.com',
  username: 'student',
  version: 999,
  length: 12,
  charset: { lowercase: true, uppercase: true, digits: true, symbols: true },
};

test('comparison handles the maximum version without attempting an unsupported increment', async () => {
  const proof = createProof();
  await proof.runProof(INPUTS);

  assert.equal(proof.element.querySelector('#proof-run3')?.textContent, 'not run');
  assert.match(proof.element.querySelector('#proof-label3')?.textContent ?? '', /maximum version 999/i);
  assert.match(proof.element.querySelector('#proof-result')?.textContent ?? '', /maximum supported version/i);
  assert.match(proof.element.textContent ?? '', /finite password space permits collisions/i);
});
