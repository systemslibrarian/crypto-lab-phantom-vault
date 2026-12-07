import { test } from 'node:test';
import assert from 'node:assert/strict';
import { JSDOM } from 'jsdom';
import type { CharsetConfig } from '../types/vault';

const dom = new JSDOM('<!doctype html><html><body></body></html>');
(globalThis as unknown as { document: Document }).document = dom.window.document;

const { createEntropyCap, WEAK_PRESET } = await import('./entropy-cap');

const ALL: CharsetConfig = { lowercase: true, uppercase: true, digits: true, symbols: true };

function text(el: HTMLElement, sel: string): string {
  return el.querySelector(sel)?.textContent ?? '';
}

function width(el: HTMLElement, sel: string): number {
  const w = el.querySelector<HTMLElement>(sel)?.style.width ?? '0%';
  return Number.parseFloat(w);
}

test('the score and the output ceilings vary independently', () => {
  const cap = createEntropyCap();
  cap.update({ masterPassphrase: 'abcdefgh', length: 20, charset: ALL });
  const short = width(cap.element, '#cap-effective-bar');
  assert.equal(text(cap.element, '#cap-effective-value'), '129 bits');
  assert.match(text(cap.element, '#cap-caption'), /38 bits/);

  cap.update({ masterPassphrase: 'ABCdef90', length: 20, charset: ALL });
  assert.equal(width(cap.element, '#cap-effective-bar'), short);
  assert.match(text(cap.element, '#cap-caption'), /48 bits/);

  cap.update({ masterPassphrase: 'abcdefgh', length: 64, charset: ALL });
  assert.ok(width(cap.element, '#cap-effective-bar') > short);
  assert.equal(text(cap.element, '#cap-effective-value'), '256 bits');
  assert.match(text(cap.element, '#cap-caption'), /38 bits/);
});

test('long-output chart separates format capacity from the fixed 256-bit seed ceiling', () => {
  const cap = createEntropyCap();
  cap.update({ masterPassphrase: 'A1!a'.repeat(24), length: 64, charset: ALL });
  assert.equal(text(cap.element, '#cap-effective-value'), '256 bits');
  assert.match(text(cap.element, '#cap-ceiling-value'), /^414 bits/);
  assert.match(text(cap.element, '#cap-verdict'), /256-bit.*seed/i);
  assert.match(text(cap.element, '#cap-caption'), /actual entropy.*not measured/i);
});

test('clearing the passphrase removes its score and retains the seed marker', () => {
  const cap = createEntropyCap();
  cap.update({ masterPassphrase: 'abcdefgh', length: 64, charset: ALL });
  const line = cap.element.querySelector<HTMLElement>('#cap-line');
  const left = line?.style.left;
  cap.update({ masterPassphrase: '', length: 64, charset: ALL });
  assert.equal(line?.style.left, left);
  assert.equal(text(cap.element, '#cap-effective-value'), '256 bits');
  assert.match(text(cap.element, '#cap-caption'), /Type a master passphrase/i);
  assert.equal(text(cap.element, '#cap-verdict'), '');
});

test('Unicode input withholds the printable-ASCII passphrase heuristic', () => {
  const cap = createEntropyCap();
  cap.update({ masterPassphrase: 'correct🔐horse', length: 20, charset: ALL });

  assert.match(text(cap.element, '#cap-effective-name'), /format\/seed/i);
  assert.match(text(cap.element, '#cap-caption'), /estimate withheld/i);
  assert.match(text(cap.element, '#cap-caption'), /outside the printable-ASCII/i);
  assert.equal(text(cap.element, '#cap-effective-value'), '129 bits');
  assert.doesNotMatch(text(cap.element, '#cap-caption'), /correct.*bits/i);
});

test('the weak preset cranks every knob yet stays weak by design', () => {
  assert.equal(WEAK_PRESET.length, 64);
  assert.deepEqual(WEAK_PRESET.charset, ALL);
  assert.equal(WEAK_PRESET.masterPassphrase, 'password123');
});

test('onWeakPreset fires the registered handler when the button is clicked', () => {
  const cap = createEntropyCap();
  let fired = 0;
  cap.onWeakPreset(() => {
    fired += 1;
  });
  cap.element.querySelector<HTMLButtonElement>('#cap-weak-preset')?.click();
  assert.equal(fired, 1);
});
