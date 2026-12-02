const TEXT_EXT = /\.(?:txt|md|mdx|rst|adoc|js|jsx|ts|tsx|mjs|cjs|json|jsonc|jsonl|ndjson|html?|css|scss|sass|less|py|pyw|pyi|rs|go|java|kt|kts|cs|fs|fsx|c|h|cpp|hpp|cc|sh|bash|zsh|fish|bat|cmd|ps1|psm1|ya?ml|toml|ini|cfg|conf|config|xml|xaml|svg|sql|properties|log|csv|tsv|pem|key|env|rb|php|vue|svelte|dart|swift|m|mm|r|lua|pl|ex|exs|erl|hrl|clj|cljs|scala|gradle|tf|tfvars|hcl|proto|graphql|gql|ipynb|lock|gitignore|dockerignore|editorconfig|sln|csproj|vbproj|vb|resx|nuspec|props|targets|asm|s|cmake|map)$/i;
const BINARY_EXT = /\.(?:png|jpe?g|gif|webp|avif|ico|bmp|tiff?|heic|woff2?|ttf|otf|eot|mp[34]|m4[av]|wav|ogg|flac|aac|webm|mov|avi|mkv|pdf|docx?|xlsx?|pptx?|exe|dll|so|dylib|o|a|class|pyc|pyo|db|sqlite3?|p12|pfx|jks|keystore)$/i;
const ARCHIVE_EXT = /\.(?:zip|7z|rar|tar|gz|bz2|xz|tgz|jar|war|nupkg)$/i;

export function classifyPath(path) {
  const name = path.split('/').pop();
  if (TEXT_EXT.test(name) || /^\.(?:env(?:\..*)?|npmrc|yarnrc|pypirc|netrc|git-credentials|htpasswd|bashrc|zshrc)$/i.test(name) || /^(?:Dockerfile(?:\..*)?|Makefile|CMakeLists\.txt|LICENSE|README|Procfile|Gemfile|Rakefile|Vagrantfile|id_(?:rsa|ed25519|ecdsa|dsa))$/i.test(name)) return 'text';
  if (ARCHIVE_EXT.test(name)) return 'archive';
  if (BINARY_EXT.test(name)) return 'binary';
  return 'unknown';
}

export function isPlaceholder(value) {
  return /^(?:(?:example|placeholder|changeme|dummy|sample|test|demo)(?:[_ -].*)?|your[_ -].*|replace[_ -].*|insert[_ -].*|process\.env\..*|import\.meta\.env\..*|os\.(?:getenv|environ).*|(?:config|settings|secrets|env)\..*|\$[A-Za-z_][\w]*|\$\{.*\}|\{\{.*\}\}|<[^>]+>|\*{3,}|x{3,})$/i.test(value) || /^(.)\1{5,}$/.test(value);
}

const known = [
  ['github-token', 'GitHub token pattern', /\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{40,255})\b/g],
  ['aws-key', 'AWS access key ID pattern', /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g],
  ['google-key', 'Google API key pattern', /\bAIza[A-Za-z0-9_-]{35}\b/g],
  ['slack-token', 'Slack token pattern', /\bxox[baprs]-[A-Za-z0-9-]{20,200}\b/g],
  ['npm-token', 'npm token pattern', /\bnpm_[A-Za-z0-9]{36}\b/g],
  ['stripe-secret', 'Stripe secret key pattern', /\b(?:sk|rk)_(?:live|test|prod)_[A-Za-z0-9]{10,99}\b/g],
  ['discord-webhook', 'Discord webhook credential', /https:\/\/(?:canary\.|ptb\.)?discord(?:app)?\.com\/api(?:\/v\d+)?\/webhooks\/\d{17,22}\/[A-Za-z0-9_-]{40,}/g],
  ['credential-url', 'Credentials embedded in URL', /\b(?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^\s/:@]+:([^\s/@"'`<>]{4,})@/gi],
  ['authorization-header', 'Authorization header credential', /\bAuthorization["']?\s*:\s*["']?(?:Basic|Bearer)\s+([A-Za-z0-9+/_=.-]{12,})/gi]
];
const secretName = /(?:^|[_.-])(?:password|passwd|pwd|secret|token|api_?key|access_?key|private_?key|auth_?token|client_?secret)(?:$|[_.-])/i;
const assignments = /["']?([A-Za-z_][\w.-]{0,80})["']?\s*[:=]\s*(?:"([^"\r\n]{1,512})"|'([^'\r\n]{1,512})'|`([^`\r\n]{1,512})`|([^\s"'`;,}#]{1,512}))/g;

export function scanContent(file) {
  const { text, path } = file;
  if (typeof text !== 'string') return [];
  const out = [], covered = [], dedupe = new Set();
  const starts = [0];
  for (let i = 0; i < text.length; i++) if (text[i] === '\n') starts.push(i + 1);
  const lineAt = index => {
    let lo = 0, hi = starts.length;
    while (lo + 1 < hi) { const mid = (lo + hi) >> 1; if (starts[mid] <= index) lo = mid; else hi = mid; }
    return lo + 1;
  };
  const add = (rule, severity, title, index, reason, confidence = 'pattern') => {
    const line = lineAt(index), id = `${rule}:${line}`;
    if (dedupe.has(id)) return;
    dedupe.add(id);
    out.push({ rule, severity, title, path, line, confidence, reason, fix: 'Remove real credentials from shared source and use excluded local configuration. If a real secret was exposed, revoke or rotate it; deleting its current file does not erase Git history.' });
  };

  for (const [rule, title, re] of known) {
    re.lastIndex = 0;
    let count = 0;
    for (const m of text.matchAll(re)) {
      if (rule === 'aws-key' && m[0] === 'AKIAIOSFODNN7EXAMPLE') continue;
      if ((rule === 'credential-url' || rule === 'authorization-header') && isPlaceholder(m[1])) continue;
      covered.push([m.index, m.index + m[0].length]);
      add(rule, 'high', title, m.index, 'A recognizable credential format matched. Its value is hidden and has not been validated online.');
      if (++count >= 20) break;
    }
  }

  const keyHeader = /-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----/g;
  let keyCount = 0;
  for (const m of text.matchAll(keyHeader)) {
    const material = text.slice(m.index + m[0].length, m.index + m[0].length + 4096);
    const keyFile = /(?:\.(?:pem|key)$|(?:^|\/)id_(?:rsa|ed25519|ecdsa|dsa)$)/i.test(path);
    const realBlock = /^\s*[A-Za-z0-9+/=\r\n]{64,}-----END /m.test(material);
    add('private-key', keyFile || realBlock ? 'high' : 'warning', keyFile || realBlock ? 'Private key detected' : 'Private-key marker needs review', m.index, keyFile || realBlock ? 'A private-key header appears in a key file or alongside key-like material.' : 'A private-key header appears without a confirmed key block. It may be a documentation example.', keyFile || realBlock ? 'pattern' : 'possible');
    if (++keyCount >= 20) break;
  }

  assignments.lastIndex = 0;
  let count = 0;
  for (const m of text.matchAll(assignments)) {
    const name = m[1].replace(/([a-z])([A-Z])/g, '$1_$2').replace(/^_+/, '');
    if (!secretName.test(name) || /(?:public|publishable|example|sample|template)(?:_|$)/i.test(name)) continue;
    const value = m[2] ?? m[3] ?? m[4] ?? m[5];
    const quoted = m[2] !== undefined || m[3] !== undefined || m[4] !== undefined;
    if (value.length < 6 || isPlaceholder(value)) continue;
    if (!quoted && (/^(?:true|false|null|undefined|none|[A-Za-z_]\w*\(|(?:[A-Za-z_]\w*\.)+[A-Za-z_]\w*)$/i.test(value) || (!/\.(?:env|ini|cfg|conf|properties)$/i.test(path) && !/(?:^|\/)\.env(?:\.|$)/i.test(path) && !/[0-9_+/-]/.test(value)))) continue;
    const valueIndex = m.index + m[0].lastIndexOf(value);
    if (covered.some(([start, end]) => valueIndex < end && valueIndex + value.length > start)) continue;
    add(quoted ? 'assigned-secret' : 'unquoted-secret', 'warning', 'Possible hardcoded credential', valueIndex, 'A credential-related setting has a literal value. Placeholder and environment-variable references are excluded; review whether this value is real.', 'possible');
    if (++count >= 20) break;
  }

  const localPaths = /(?:[A-Za-z]:[\\/](?:Users|Projects|Work|Dev)[\\/][^\s"'<>`]+|\/(?:Users|home)\/[^/\s"'<>`]+\/[^\s"'<>`]+)/g;
  let pathCount = 0;
  for (const m of text.matchAll(localPaths)) {
    const line = lineAt(m.index), id = `local-path:${line}`;
    if (!dedupe.has(id)) {
      dedupe.add(id);
      out.push({ rule: 'local-path', severity: 'info', title: 'Machine-specific path', path, line, confidence: 'possible', reason: 'This absolute path may not work on another machine.', fix: 'Use a relative path or a configuration variable, or keep it if it is an intentional example.' });
    }
    if (++pathCount >= 10) break;
  }
  return out;
}
