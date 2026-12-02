import test from 'node:test';
import assert from 'node:assert/strict';
import { inspectFile } from '../scanner.js';
import { scanProject } from '../engine.js';
import { fromFiles, fromDrop } from '../intake.js';
import { assessReport } from '../assessment.js';

const file = (path, text = '') => {
  const bytes = new TextEncoder().encode(text);
  return { path, size: bytes.byteLength, read: async () => bytes.buffer };
};
const inspect = (text, path = 'config.js') => inspectFile({ text, path, size: text.length });

test('scans text with an unknown extension instead of silently skipping it', async () => {
  const result = await scanProject([file('settings.custom', 'DB_PASSWORD="realistic-password-123"')]);
  assert.equal(result.textScanned, 1);
  assert.equal(result.skipped.length, 0);
  assert.ok(result.findings.some(f => f.rule === 'assigned-secret'));
});

test('reads UTF-16 text with a BOM', async () => {
  const bytes = Buffer.concat([Buffer.from([255, 254]), Buffer.from('API_KEY=realistic-value-123', 'utf16le')]);
  const result = await scanProject([{ path: 'config.ini', size: bytes.length, read: async () => bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) }]);
  assert.equal(result.textScanned, 1);
  assert.ok(result.findings.some(f => f.rule === 'unquoted-secret'));
});

test('detects namespaced, camelCase and short literal password settings', () => {
  for (const text of ['DB_PASSWORD="pass123"', 'clientSecret: "secret-value-123"', 'AWS_SECRET_ACCESS_KEY="abcdef1234567890"', '_authToken="realistic-value-123"']) {
    assert.ok(inspect(text).length, text);
  }
});

test('ignores environment references, example values, and public settings', () => {
  for (const text of ['apiKey: process.env.API_KEY', 'apiKey: "${API_KEY}"', 'password: "YOUR_PASSWORD_HERE"', 'password: config.password', 'publicApiKey: "public-setting-123"', 'password: true']) {
    assert.equal(inspect(text).length, 0, text);
  }
});

test('does not duplicate a provider match with a generic assignment match', () => {
  const result = inspect(`GITHUB_TOKEN="${'ghp_' + 'A1b2'.repeat(9)}"`);
  assert.equal(result.length, 1);
  assert.equal(result[0].severity, 'high');
});

test('supports additional npm, Stripe and webhook credential formats', () => {
  const cases = [
    ['npm_' + 'a1B2'.repeat(9), 'npm-token'],
    ['sk_live_' + 'a1B2'.repeat(6), 'stripe-secret'],
    ['https://discord.com/api/webhooks/' + '1'.repeat(18) + '/' + 'Ab12'.repeat(12), 'discord-webhook']
  ];
  for (const [text, rule] of cases) assert.ok(inspect(text).some(f => f.rule === rule), rule);
});

test('authorization credentials are found while placeholder headers are excluded', () => {
  assert.ok(inspect('Authorization: Bearer abcdef1234567890').some(f => f.rule === 'authorization-header'));
  assert.equal(inspect('Authorization: Bearer YOUR_ACCESS_TOKEN_HERE').length, 0);
});

test('a documentation key header alone is a warning, not a confirmed key', () => {
  const result = inspect('-----BEGIN ' + 'PRIVATE KEY-----', 'README.md');
  assert.equal(result[0].severity, 'warning');
  assert.equal(result[0].confidence, 'possible');
});

test('official AWS example does not produce a high-priority credential match', () => {
  assert.equal(inspect('AKIAIOSFODNN7EXAMPLE').length, 0);
});

test('environment example variants still receive content checks', () => {
  assert.equal(inspect('API_KEY=example', '.env.production.example').length, 0);
  assert.ok(inspect('API_KEY=realistic-value-123', '.env.production.example').some(f => f.rule === 'unquoted-secret'));
});

test('regular GitHub limit is distinct from the custom size-warning threshold', () => {
  const result = inspectFile({ path: 'video.mp4', size: 101 * 1024 ** 2 }, 50);
  assert.equal(result[0].rule, 'github-file-limit');
  assert.equal(result[0].severity, 'high');
  assert.equal(result.filter(f => f.rule === 'large-file').length, 0);
});

test('assessment distinguishes known binary scope from unreadable text', async () => {
  const media = await scanProject([file('README.md'), file('image.png')]);
  assert.equal(media.assessment.state, 'ready');
  assert.equal(media.skipped[0].incomplete, false);
  const unreadable = await scanProject([{ path: 'config.txt', size: 1, read: async () => { throw new Error('Read error'); } }]);
  assert.equal(unreadable.assessment.state, 'incomplete');
});

test('assessment blocks known credentials, reviews possible values and rejects empty scope', async () => {
  const high = await scanProject([file('key.pem', '-----BEGIN ' + 'PRIVATE KEY-----')]);
  assert.equal(high.assessment.state, 'not-ready');
  const possible = await scanProject([file('config.js', 'password="pass123"')]);
  assert.equal(possible.assessment.state, 'review');
  const excluded = await scanProject([file('.git/config')]);
  assert.equal(excluded.assessment.state, 'incomplete');
});

test('nested archives and unsafe skipped entries prevent a clean readiness verdict', async () => {
  const nested = await scanProject([file('bundle.zip')]);
  assert.equal(nested.assessment.state, 'incomplete');
  const unsafe = await scanProject([file('README.md')], { notes: [{ path: 'ZIP entry', reason: 'Unsafe path', incomplete: true }] });
  assert.equal(unsafe.assessment.state, 'incomplete');
});

test('assessment reasons and exported findings do not reveal credential values', async () => {
  const secret = 'ghp_' + 'Ab12'.repeat(9);
  const report = await scanProject([file('config.js', `GITHUB_TOKEN="${secret}"`)]);
  assert.ok(!JSON.stringify(report).includes(secret));
  assert.equal(report.assessment.title, 'Do not upload yet');
});

test('single-file selection preserves names and uses lazy reads', async () => {
  const blob = new Blob(['hello']);
  const input = { name: 'settings.custom', size: blob.size, arrayBuffer: () => blob.arrayBuffer() };
  const files = fromFiles([input]);
  assert.equal(files[0].path, 'settings.custom');
  assert.equal(new TextDecoder().decode(await files[0].read()), 'hello');
});

test('dragged directories drain every directory-reader batch', async () => {
  const leaf = name => ({ name, isFile: true, file: resolve => resolve({ size: 0, arrayBuffer: async () => new ArrayBuffer(0) }) });
  let batch = 0;
  const root = { name: 'project', isDirectory: true, createReader: () => ({ readEntries: resolve => resolve(batch++ === 0 ? [leaf('one.js')] : batch === 2 ? [leaf('two.js')] : []) }) };
  const files = await fromDrop([{ kind: 'file', webkitGetAsEntry: () => root }], []);
  assert.deepEqual(files.map(f => f.path), ['one.js', 'two.js']);
  assert.equal(batch, 3);
});

test('file drop fallback works without directory-entry API', async () => {
  const blob = new Blob(['hello']);
  const input = { name: 'file.txt', size: blob.size, arrayBuffer: () => blob.arrayBuffer() };
  assert.equal((await fromDrop([{ kind: 'file' }], [input]))[0].path, 'file.txt');
});
