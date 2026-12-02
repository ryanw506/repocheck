import test from 'node:test';
import assert from 'node:assert/strict';
import { scanProject, decodeText } from '../engine.js';
import { inspectFile, LIMITS } from '../scanner.js';

const file = (path, text = '') => {
  const bytes = new TextEncoder().encode(text);
  return { path, size: bytes.length, read: async () => bytes.buffer };
};

test('project scan respects ignore rules, scans text and exports no source values', async () => {
  const secret = 'credential-for-unit-test-123';
  const files = [file('.gitignore', '.env.local\nnode_modules/'), file('.env.local', `PASSWORD=${secret}`), file('node_modules/x.js'), file('src/config.js', `password="${secret}"`), file('README.md', '# Hello')];
  const result = await scanProject(files);
  assert.equal(result.scanned, 3);
  assert.equal(result.ignored, 2);
  assert.equal(result.textScanned, 3);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].line, 1);
  assert.ok(!JSON.stringify(result).includes(secret));
});

test('turning ignore handling off includes dependencies and environment files', async () => {
  const result = await scanProject([file('.gitignore', 'node_modules/\n.env'), file('.env'), file('node_modules/x.js')], { respectIgnore: false });
  assert.equal(result.ignored, 0);
  assert.ok(result.findings.some(f => f.rule === 'dependency-file'));
  assert.ok(result.findings.some(f => f.rule === 'environment-file'));
});

test('ignoring .gitignore itself still applies its rules', async () => {
  const result = await scanProject([file('.gitignore', '.gitignore\nprivate/'), file('private/keys.pem', '-----BEGIN ' + 'PRIVATE KEY-----'), file('README.md')]);
  assert.equal(result.ignored, 2);
  assert.equal(result.findings.length, 0);
});

test('Git metadata is excluded even when ignore handling is disabled', async () => {
  const result = await scanProject([file('.git/config'), file('README.md')], { respectIgnore: false });
  assert.equal(result.ignored, 1);
  assert.equal(result.scanned, 1);
});

test('nested rules do not leak into sibling directories', async () => {
  const result = await scanProject([file('server/.gitignore', '*.log'), file('server/error.log'), file('client/error.log')]);
  assert.equal(result.ignored, 1);
  assert.equal(result.findings.filter(f => f.rule === 'temporary-file').length, 1);
});

test('large text and binary files are not read and are disclosed', async () => {
  let read = false;
  const result = await scanProject([{ path: 'huge.js', size: LIMITS.text + 1, read: async () => { read = true; } }, file('image.png')]);
  assert.equal(read, false);
  assert.equal(result.skipped.length, 2);
  assert.equal(result.textScanned, 0);
  assert.equal(result.scanned, 2);
});

test('read failures do not discard findings from other files', async () => {
  const result = await scanProject([{ path: 'locked.txt', size: 10, read: async () => { throw new Error('Unavailable'); } }, file('.env')]);
  assert.equal(result.skipped.length, 1);
  assert.ok(result.findings.some(f => f.rule === 'environment-file'));
});

test('binary and invalid UTF-8 text are disclosed', async () => {
  const result = await scanProject([{ path: 'binary.txt', size: 2, read: async () => new Uint8Array([0, 1]).buffer }, { path: 'invalid.txt', size: 1, read: async () => new Uint8Array([255]).buffer }]);
  assert.equal(result.textScanned, 0);
  assert.equal(result.skipped.length, 2);
  assert.equal(decodeText(new Uint8Array([0]).buffer), null);
});

test('unsupported and unreadable ignore rules are disclosed', async () => {
  const result = await scanProject([file('.gitignore', '[abc].txt'), file('a.txt')]);
  assert.equal(result.notices.length, 1);
  assert.equal(result.scanned, 2);
});

test('unsafe paths are not read or rendered as raw path values', async () => {
  const result = await scanProject([{ path: '../private.txt', size: 2, read: async () => { throw new Error('Must not be read'); } }]);
  assert.equal(result.scanned, 0);
  assert.equal(result.skipped[0].path, 'Invalid path');
});

test('unquoted environment values are checked without leaking them', () => {
  const text = 'API_KEY=realistic-unit-test-value';
  const found = inspectFile({ path: '.env.example', size: text.length, text });
  assert.ok(found.some(f => f.rule === 'unquoted-secret'));
  assert.ok(!JSON.stringify(found).includes('realistic-unit-test-value'));
});

test('placeholder words embedded in actual literal values do not suppress findings', () => {
  const text = 'password="myexamplepassword123"';
  assert.ok(inspectFile({ path: 'config.js', size: text.length, text }).some(f => f.rule === 'assigned-secret'));
});

test('validates selection and scan settings', async () => {
  await assert.rejects(scanProject([]), /No files/);
  await assert.rejects(scanProject([file('x.txt')], { sizeWarningMiB: -1 }), /threshold/);
  await assert.rejects(scanProject(Array(LIMITS.files + 1).fill(file('x.txt'))), /Too many/);
});
