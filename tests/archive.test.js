import test from 'node:test';
import assert from 'node:assert/strict';
import '../vendor/jszip.min.js';
import { readArchive } from '../archive.js';
import { scanProject } from '../engine.js';
import { LIMITS } from '../scanner.js';

const Zip = globalThis.JSZip;
const build = async entries => {
  const zip = new Zip();
  for (const [name, content] of entries) zip.file(name, content);
  return zip.generateAsync({ type: 'uint8array', compression: 'DEFLATE' });
};

test('real ZIP round trip reads files and uses the production scan engine', async () => {
  const data = await build([['project/.gitignore', 'ignored/'], ['project/ignored/file.txt', 'ignored'], ['project/src/config.js', 'password="zip-round-trip-value"']]);
  const { files } = await readArchive(data, Zip, data.length);
  assert.ok(files.some(f => f.path === 'src/config.js'));
  const report = await scanProject(files);
  assert.equal(report.ignored, 1);
  assert.ok(report.findings.some(f => f.rule === 'assigned-secret'));
});

test('rejects corrupt and empty archives', async () => {
  await assert.rejects(readArchive(new Uint8Array([1, 2, 3]), Zip, 3));
  const empty = await build([]);
  await assert.rejects(readArchive(empty, Zip, empty.length), /no files/);
});

test('unsafe ZIP traversal paths are skipped before reading', async () => {
  const data = await build([['../escape.txt', 'unsafe'], ['safe.txt', 'safe']]);
  const result = await readArchive(data, Zip, data.length);
  assert.equal(result.files.length, 1);
  assert.equal(result.files[0].path, 'safe.txt');
  assert.equal(result.notes.length, 1);
});

test('rejects archives that only contain unsafe entries', async () => {
  const data = await build([['../escape.txt', 'unsafe']]);
  await assert.rejects(readArchive(data, Zip, data.length), /No safe files/);
});

test('rejects oversize compressed input before parsing', async () => {
  await assert.rejects(readArchive(new Uint8Array(), Zip, LIMITS.zip + 1), /50 MiB/);
});

test('rejects excessive expanded sizes before entry decompression', async () => {
  let read = false;
  const fake = { loadAsync: async () => ({ files: { item: { name: 'large.txt', _data: { uncompressedSize: LIMITS.expanded + 1 }, async: () => { read = true; } } } }) };
  await assert.rejects(readArchive(new Uint8Array(), fake, 1), /200 MiB/);
  assert.equal(read, false);
});

test('does not strip a .git directory into the scan root', async () => {
  const data = await build([['.git/config', 'metadata']]);
  const { files } = await readArchive(data, Zip, data.length);
  assert.equal(files[0].path, '.git/config');
  assert.equal((await scanProject(files)).ignored, 1);
});

test('skips UNIX symlink entries', async () => {
  const zip = new Zip();
  zip.file('link', '/private/target', { unixPermissions: 0o120777 });
  zip.file('safe.txt', 'hello');
  const data = await zip.generateAsync({ type: 'uint8array', platform: 'UNIX' });
  const { files, notes } = await readArchive(data, Zip, data.length);
  assert.equal(files.length, 1);
  assert.equal(notes.length, 1);
});
