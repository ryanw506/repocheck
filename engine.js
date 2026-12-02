import { LIMITS, safePath, parseIgnore, isIgnored, inspectFile, sortFindings } from './scanner.js';
import { classifyPath } from './detection.js';
import { assessReport } from './assessment.js';

const pause = () => new Promise(resolve => setTimeout(resolve, 0));
export function decodeText(buffer) {
  const bytes = new Uint8Array(buffer);
  if (bytes[0] === 0xff && bytes[1] === 0xfe) return new TextDecoder('utf-16le', { fatal: true }).decode(bytes);
  if (bytes[0] === 0xfe && bytes[1] === 0xff) return new TextDecoder('utf-16be', { fatal: true }).decode(bytes);
  if (bytes.includes(0)) return null;
  let controls = 0;
  for (const byte of bytes.subarray(0, 8192)) if (byte < 32 && ![9, 10, 12, 13].includes(byte)) controls++;
  if (controls > Math.max(1, Math.min(bytes.length, 8192) * 0.01)) return null;
  return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
}

export async function scanProject(files, { source = 'Project', respectIgnore = true, sizeWarningMiB = 10, notes = [], onProgress = () => {} } = {}) {
  if (!files.length) throw new Error('No files selected.');
  if (files.length > LIMITS.files) throw new Error('Too many files (10,000 maximum).');
  if (!Number.isFinite(sizeWarningMiB) || sizeWarningMiB <= 0) throw new Error('Invalid file size threshold.');
  const skipped = [...notes], notices = [], findings = [], rules = [], cache = new Map();
  let textBytes = 0, scanned = 0, ignored = 0, textScanned = 0;
  const valid = files.filter(file => {
    if (safePath(file.path)) return true;
    skipped.push({ path: 'Invalid path', category: 'unsafe', incomplete: true, reason: 'Not read.' });
    return false;
  });

  if (respectIgnore) {
    const ignores = valid.filter(file => /(?:^|\/)\.gitignore$/.test(file.path) && !file.path.split('/').includes('.git'))
      .sort((a, b) => a.path.split('/').length - b.path.split('/').length || a.path.localeCompare(b.path));
    for (const file of ignores) {
      const base = file.path.slice(0, -'.gitignore'.length);
      // Ignoring .gitignore itself does not stop Git from applying its rules.
      if (isIgnored(base + '__repocheck_directory_probe__', rules)) continue;
      if (file.size > LIMITS.text || textBytes + file.size > LIMITS.totalText) {
        notices.push(`Ignore rules not read because of text limits: ${file.path}`);
        continue;
      }
      textBytes += file.size;
      try {
        const text = decodeText(await file.read());
        if (text === null) throw new Error('Binary ignore file');
        cache.set(file.path, text);
        const parsed = parseIgnore(text, base);
        rules.push(...parsed.rules);
        if (parsed.unsupported.length) notices.push(`Unsupported patterns in ${file.path} were not applied.`);
      } catch {
        notices.push(`Could not read ignore rules in ${file.path}`);
      }
      await pause();
    }
  }

  for (let i = 0; i < valid.length; i++) {
    const file = valid[i];
    if (file.path.split('/').includes('.git') || (respectIgnore && isIgnored(file.path, rules))) {
      ignored++;
      continue;
    }
    let text;
    const skip = (reason, category, incomplete = true) => skipped.push({ path: file.path, reason, category, incomplete });
    const type = classifyPath(file.path);
    if (type === 'binary') skip('Name and size checked only; known binary/media format. Content is outside text-scanning scope.', 'binary', false);
    else if (type === 'archive') skip('Nested archive not expanded. Inspect its extracted contents separately.', 'archive');
    else if (file.size > LIMITS.text) skip('Name and size checked only; content exceeds the 2 MiB read limit.', 'size');
    else if (!cache.has(file.path) && textBytes + file.size > LIMITS.totalText) skip('Name and size checked only; 40 MiB text budget reached.', 'budget');
    else {
      if (!cache.has(file.path)) textBytes += file.size;
      try {
        text = cache.has(file.path) ? cache.get(file.path) : decodeText(await file.read());
        if (text === null) {
          text = undefined;
          skip('Name and size checked only; binary content in a text or unknown file.', 'binary-detected');
        } else textScanned++;
      } catch {
        skip('Unreadable content or unsupported encoding; name and size checked only.', 'read-error');
      }
    }
    findings.push(...inspectFile({ path: file.path, size: file.size, text }, sizeWarningMiB));
    scanned++;
    if (findings.length >= 5000) {
      notices.push('Stopped at the 5,000 finding limit. Scan a smaller selection to review remaining files.');
      for (const remaining of valid.slice(i + 1)) skipped.push({ path: remaining.path, category: 'limit', incomplete: true, reason: 'Not scanned; finding limit reached.' });
      break;
    }
    onProgress(i + 1, valid.length);
    if (i % 10 === 0) await pause();
  }

  const report = {
    version: '1.1.0', source, createdAt: new Date().toISOString(), scope: 'selected-files-only',
    settings: { respectIgnore, sizeWarningMiB }, scanned, textScanned, ignored, skipped, notices,
    findings: sortFindings(findings),
    limitations: [
      'Git history, tracking and staged content are not inspected.',
      'No findings does not guarantee that the project contains no secrets.',
      'Images and nested archives are not scanned for secrets.',
      '.gitignore support is partial; the browser cannot identify tracked files.',
      'Matches are capped per credential rule and per file.',
      'Known binary/media contents are not scanned; unknown file types are inspected as text when possible.'
    ]
  };
  report.assessment = assessReport(report);
  return report;
}
