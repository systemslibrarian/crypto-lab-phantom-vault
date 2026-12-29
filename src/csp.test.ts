import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

/**
 * Which scripts the page's Content Security Policy lets run. Every inline script is named by its
 * SHA-256 hash, the page's own two and the one in the frame of the Python runner,
 * so an edit to one of those scripts must come with its new hash, or the browser refuses to run it.
 */
const page = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
const sha256 = (text: string): string => `'sha256-${createHash('sha256').update(text, 'utf8').digest('base64')}'`;

const scriptSrc = (): string[] => {
  const policy = /http-equiv="Content-Security-Policy"\s+content="([^"]*)"/.exec(page)?.[1] ?? '';
  const directive = policy.split(';').map((part) => part.trim()).find((part) => part.startsWith('script-src '));
  return directive?.split(/\s+/).slice(1) ?? [];
};
const inlineScripts = [...page.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map((match) => match[1]!);
/** The hash that the pinned shared component publishes for the script of its runner's frame. */
const sandboxHash = `'${/PYTHON_SANDBOX_SCRIPT_HASH = '(sha256-[^']+)'/.exec(readFileSync(new URL('../node_modules/crypto-lab-hidden-bit/src/student/python/sandbox.ts', import.meta.url), 'utf8'))?.[1]}'`;

test('script-src names every inline script by its hash and allows nothing unsafe', () => {
  assert.equal(inlineScripts.length, 2);
  assert.deepEqual(scriptSrc(), ["'self'", ...inlineScripts.map(sha256), sandboxHash, "'wasm-unsafe-eval'", 'blob:']);
});

test('the page has no inline event handler, which a hash cannot allow', () => {
  assert.doesNotMatch(page, /<[^>]+\son[a-z]+\s*=/i);
});
