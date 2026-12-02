import { LIMITS } from './scanner.js';

export function fromFiles(files, folder = false) {
  const list = [...files];
  if (list.length > LIMITS.files) throw new Error('Too many files (10,000 maximum).');
  return list.map(file => ({
    path: folder ? file.webkitRelativePath.split('/').slice(1).join('/') || file.name : file.webkitRelativePath || file.name,
    size: file.size,
    read: () => file.arrayBuffer()
  }));
}

// Chromium directory readers return repeated batches (often 100 entries at a time).
// Keep reading until the reader returns an empty batch.
export async function fromDrop(items, fallbackFiles) {
  const entries = [...items].filter(item => item.kind === 'file').map(item => item.webkitGetAsEntry?.());
  if (!entries.length || entries.some(entry => !entry)) return fromFiles(fallbackFiles);
  const files = [];
  const add = async (entry, prefix) => {
    const path = prefix + entry.name;
    if (entry.isFile) {
      const file = await new Promise((resolve, reject) => entry.file(resolve, reject));
      files.push({ path, size: file.size, read: () => file.arrayBuffer() });
      if (files.length > LIMITS.files) throw new Error('Too many files (10,000 maximum).');
    } else if (entry.isDirectory) {
      const reader = entry.createReader();
      while (true) {
        const batch = await new Promise((resolve, reject) => reader.readEntries(resolve, reject));
        if (!batch.length) break;
        for (const child of batch) await add(child, path + '/');
      }
    }
  };
  for (const entry of entries) await add(entry, '');
  if (entries.length === 1 && entries[0].isDirectory) {
    const prefix = entries[0].name.length + 1;
    for (const file of files) file.path = file.path.slice(prefix);
  }
  return files;
}
