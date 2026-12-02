import { classifyPath, scanContent } from './detection.js';
export const LIMITS = { files: 10000, text: 2 * 1024 ** 2, totalText: 40 * 1024 ** 2, zip: 50 * 1024 ** 2, expanded: 200 * 1024 ** 2 };
export function safePath(p) { return typeof p === 'string' && p.length > 0 && !p.includes('\0') && !p.includes('\\') && !p.startsWith('/') && !/^[A-Za-z]:/.test(p) && !p.split('/').some(part => part === '..' || part === '.' || part === ''); }
const escapeRE = c => /[\\^$+.()|{}\[\]]/.test(c) ? '\\' + c : c;
function glob(pattern) {
  let out = '';
  for (let i = 0; i < pattern.length; i++) {
    const c = pattern[i];
    if(c === '*' && pattern[i+1] === '*') { i++; if(pattern[i+1] === '/') { i++; out += '(?:.*/)?'; } else out += '.*'; }
    else if(c === '*') out += '[^/]*'; else if(c === '?') out += '[^/]'; else out += escapeRE(c);
  }
  return out;
}
export function parseIgnore(text, base = '') {
  const rules = [], unsupported = [];
  for(const original of text.split(/\r?\n/)) {
    const line = original.trimEnd();
    if(!line || line.startsWith('#')) continue;
    if(/[\[\]\\]/.test(line)) { unsupported.push(line); continue; }
    const negate = line.startsWith('!'); let p = negate ? line.slice(1) : line;
    if(!p) continue;
    const directory = p.endsWith('/'); p = p.replace(/\/$/, '');
    const anchored = p.startsWith('/') || p.includes('/'); p = p.replace(/^\//, '');
    rules.push({base, negate, directory, re: new RegExp((anchored ? '^' : '(?:^|/)') + glob(p) + '$')});
  }
  return {rules, unsupported};
}
export function isIgnored(path, rules) {
  const parts = path.split('/');
  // Test parent directories first: an excluded directory must itself be re-included.
  for(let n = 1; n <= parts.length; n++) {
    const candidate = parts.slice(0,n).join('/'); let ignored = false;
    for(const r of rules) {
      if(r.directory && n === parts.length) continue;
      if(r.base && !candidate.startsWith(r.base)) continue;
      const relative = candidate.slice(r.base.length);
      if(r.re.test(relative)) ignored = !r.negate;
    }
    if(ignored) return true;
  }
  return false;
}
export function isTextFile(path) { return classifyPath(path) === 'text'; }
export function inspectFile(file, sizeMB = 10) {
  const out = [], name = file.path.split('/').pop(), path = file.path;
  const add = (rule,severity,title,reason,fix,line) => out.push({rule,severity,title,path,...(line ? {line} : {}),reason,fix});
  if(file.size > 100 * 1024 ** 2) add('github-file-limit','high','File exceeds regular GitHub file limit', 'This file is larger than 100 MiB; GitHub rejects it in regular Git.', 'Remove it from regular Git tracking or configure Git LFS. Browser-based uploads have a lower limit.');
  else if(file.size > sizeMB * 1024 ** 2) add('large-file','warning','File exceeds size threshold',`File size: ${(file.size/1024**2).toFixed(1)} MiB. Warning threshold: ${sizeMB} MiB.`,'Review whether this belongs in the repository. Consider Git LFS or separate storage.');
  if(/^\.env(?:\.|$)/i.test(name) && !/^\.env(?:\.[\w-]+)*\.(?:example|sample|template)$/i.test(name)) add('environment-file','warning','Environment file needs review','This file may contain private configuration or credentials.','Review its contents. Keep real values out of Git and provide a placeholder example if needed.');
  if(/(?:^|\/)(?:node_modules|\.venv|venv|__pycache__)(?:\/|$)/.test(path)) add('dependency-file','info','Dependency or generated file','This path is commonly recreated from project configuration.','Consider excluding it with .gitignore. Some projects intentionally include these files.');
  if(/\.(?:log|bak|tmp)$/i.test(name)) add('temporary-file','info','Log or temporary file','This may be local runtime output or a backup.','Review its contents and whether the repository needs it.');
  if(/(?:^|\/)(?:\.git-credentials|\.netrc|\.htpasswd|id_rsa|id_ed25519|id_ecdsa|id_dsa)$|\.(?:p12|pfx|jks|keystore)$/i.test(path)) add('credential-file','warning','Sensitive credential file', 'This filename is commonly used for credentials or private key stores.', 'Review the contents and exclude real credential stores before publishing.');
  out.push(...scanContent(file));
  return out;
}
export function sortFindings(findings) { const rank = {high:0,warning:1,info:2}; return findings.sort((a,b)=>rank[a.severity]-rank[b.severity] || a.path.localeCompare(b.path) || (a.line||0)-(b.line||0)); }
