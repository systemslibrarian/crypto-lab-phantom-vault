import { test } from 'node:test';
import assert from 'node:assert/strict';
import { JSDOM } from 'jsdom';

const dom = new JSDOM('<!doctype html><html><body></body></html>');
(globalThis as unknown as { document: Document }).document = dom.window.document;
(globalThis as unknown as { window: unknown }).window = dom.window;

const { createOutput } = await import('./output');
const allClasses = { lowercase: true, uppercase: true, digits: true, symbols: true };

function text(el: HTMLElement, sel: string): string {
  return el.querySelector(sel)?.textContent ?? '';
}

test('the composition score cannot lower the format/seed ceiling', () => {
  const out = createOutput();
  for (const score of [0, 30, 50, 70, 100, 500]) {
    out.setOutput('x'.repeat(20), allClasses, 20, score);
    assert.equal(text(out.element, '#entropy-effective'), '129.4 bits');
    assert.match(text(out.element, '#entropy-ceiling'), /129.5 bits.*log₂ 89/);
    assert.equal(text(out.element, '#entropy-passphrase'), `${score.toFixed(1)} bits`);
    assert.match(text(out.element, '#entropy-note'), /actual entropy is not measured/i);
    assert.match(text(out.element, '#output-live'), /actual passphrase entropy is unknown/i);
    assert.doesNotMatch(out.element.textContent ?? '', /Strength:|at most (Weak|Fair|Strong)/);
  }
});

test('a 64-character format and large composition figure cannot exceed the 256-bit seed ceiling', () => {
  const out = createOutput();
  out.setOutput('A1!a'.repeat(16), allClasses, 64, 800);
  assert.equal(text(out.element, '#entropy-effective'), '256.0 bits');
  assert.match(text(out.element, '#entropy-ceiling'), /^414\./);
  assert.match(text(out.element, '#entropy-note'), /256-bit.*seed/i);
  assert.match(text(out.element, '#entropy-note'), /actual entropy.*not measured/i);
});

test('Unicode input withholds only the ASCII composition score', () => {
  const out = createOutput();
  out.setOutput('x'.repeat(20), allClasses, 20, null);
  assert.match(text(out.element, '#entropy-passphrase'), /^not shown/);
  assert.equal(text(out.element, '#entropy-effective'), '129.4 bits');
  assert.match(text(out.element, '#entropy-effective-name'), /format\/seed/i);
  assert.match(text(out.element, '#entropy-note'), /outside the printable-ASCII/i);
});

test('the derived password is held in a password-type field, not shown in cleartext', () => {
  const out = createOutput();
  out.setOutput('s3cr3t-derived-value', allClasses, 20, 200);
  const input = out.element.querySelector<HTMLInputElement>('#password-value');
  assert.equal(input?.value, 's3cr3t-derived-value');
  assert.equal(input?.type, 'password');
});

test('clear() resets the readout and the live-region evidence', () => {
  const out = createOutput();
  const reveal = out.element.querySelector<HTMLButtonElement>('#reveal-password')!;
  const copy = out.element.querySelector<HTMLButtonElement>('#copy-password')!;
  assert.equal(reveal.disabled, true);
  assert.equal(copy.disabled, true);
  out.setOutput('Ab1!Ab1!Ab1!Ab1!Ab12', allClasses, 20, 30);
  reveal.click();
  const input = out.element.querySelector<HTMLInputElement>('#password-value')!;
  assert.equal(input.type, 'text');
  out.clear();

  assert.equal(input.type, 'password');
  assert.equal(input.value, '');
  assert.equal(reveal.textContent, 'Reveal');
  assert.equal(reveal.disabled, true);
  assert.equal(copy.disabled, true);
  assert.equal(text(out.element, '#entropy-effective'), 'n/a');
  assert.equal(text(out.element, '#entropy-ceiling'), 'n/a');
  assert.equal(text(out.element, '#entropy-passphrase'), 'n/a');
  assert.equal(text(out.element, '#output-live'), '');
});
