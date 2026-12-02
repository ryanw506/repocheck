import { LIMITS, safePath } from './scanner.js';

// Inspect the directory before decompressing any selected content.
export async function readArchive(data, Zip, compressedSize) {
  if (compressedSize > LIMITS.zip) throw new Error('ZIP exceeds the 50 MiB limit.');
  const zip = await Zip.loadAsync(data, { createFolders: false });
  const entries = Object.values(zip.files).filter(entry => !entry.dir);
  if (entries.length > LIMITS.files) throw new Error('Archive exceeds 10,000 files.');

  // JSZip 3.10.1 exposes the central-directory sizes on its compressed entries.
  const expandedSize = entries.reduce((total, entry) => total + (entry._data?.uncompressedSize || 0), 0);
  if (expandedSize > LIMITS.expanded) throw new Error('Expanded archive exceeds 200 MiB.');

  const notes = [];
  const safe = entries.filter(entry => {
    const path = entry.unsafeOriginalName || entry.name;
    const symlink = ((entry.unixPermissions || 0) & 0o170000) === 0o120000;
    if (safePath(path) && !symlink) return true;
    notes.push({ path: 'ZIP entry', category: 'unsafe', incomplete: true, reason: 'Unsafe path or symbolic link; not read.' });
    return false;
  });
  const roots = new Set(safe.map(entry => entry.name.split('/')[0]));
  const stripRoot = roots.size === 1 && !roots.has('.git') && safe.every(entry => entry.name.includes('/'));
  const files = safe.map(entry => ({
    path: stripRoot ? entry.name.split('/').slice(1).join('/') : entry.name,
    size: entry._data?.uncompressedSize || 0,
    read: () => entry.async('arraybuffer')
  }));
  if (!files.length) throw new Error(notes.length ? 'No safe files found in this archive.' : 'The archive contains no files.');
  return { files, notes };
}
