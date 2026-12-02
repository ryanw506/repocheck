# RepoCheck

[Open RepoCheck](https://ryanw506.github.io/repocheck/) · [Source](https://github.com/ryanw506/repocheck)

Review project files before publishing them to GitHub. RepoCheck finds potential credentials, oversized files, environment files, and machine-specific configuration in a local browser scan.

**No uploads. No account. No backend.** The interface is English-only, with a minimal dark theme. Built by [ryanw506](https://github.com/ryanw506).

## Use it

1. Open the website and choose a project folder, individual files, or ZIP archive.
2. Choose whether to respect `.gitignore` and set the file-size warning threshold.
3. Select **Scan project**.
4. Review each finding, its file and line (where applicable), and its suggested action.
5. Use **Clear** to release the selection and remove its results.
6. Expand **Scan coverage** to see content that could not be inspected. Optionally export a JSON report.

The built-in demo passes synthetic files through the same scanning engine. Its sample video is simulated size metadata, not a downloaded video.

## Run locally

Install Node.js 22 or newer, open a terminal in this folder, and run:

```sh
node server.cjs
```

Open [localhost:4173](http://127.0.0.1:4173). Keep the terminal running; stop with Ctrl+C. No package installation or build is required. Opening `index.html` directly is unsupported because browsers restrict JavaScript modules on file URLs.

Use a current desktop Chrome, Edge, or Firefox browser with folder-selection support. If folder selection is unavailable, choose ZIP. Files, a single ZIP, and folders can be dropped onto the selection area. Folder drag-and-drop uses Chromium directory APIs where available; **Choose folder** or ZIP works as a fallback. Mixed selections containing nested archives leave those archives unexpanded and report incomplete coverage.

## Checks

| Check | What it reports |
| --- | --- |
| Known credentials | GitHub, npm, and Slack token patterns, AWS access key IDs, Google API key patterns, Stripe secret-key patterns, Discord webhook URLs, authorization headers, private-key headers, and credentials embedded in URLs |
| Generic credentials | Credential-named assignments including namespaced and camelCase settings; placeholders, public settings and environment references are excluded. Provider-specific matches take priority to avoid duplicate generic findings |
| Environment files | `.env` and environment-specific files; example/sample/template filenames still get content checks |
| File size | Files above the threshold you choose |
| Generated/local files | Dependency folders, temporary files, backups, and logs |
| Absolute paths | Common Windows user/development paths and Unix home paths |

Findings are suggestions for review, not automatic deletion instructions. The tool never edits files or executes project code. A matched credential is not checked for validity online.

Secret values and source snippets are not included in findings or JSON export. Reports do contain project/file names, so review a report before sharing it.

## Privacy and scope

Selected files are read in browser memory. There are no analytics, third-party fonts, remote API calls, browser-storage writes, or credential-validation requests. JSZip is bundled locally. A Content Security Policy disables outbound connection APIs.

This checks **selected current files**, not Git history, staged content, tracked-file status, or commits about to be pushed. A browser cannot determine whether an ignored file is already tracked by Git. Turn off **Respect .gitignore** if you need to review all selected files. `.git` directories are always excluded.

No findings is **not** a guarantee that publishing is safe. Some secrets will not match these patterns; some matches will be false positives. If a real credential has already been exposed, revoke or rotate it with its provider. Removing it from a current file does not erase its history.

### Ignore rules

Root and nested `.gitignore` files support comments, `*`, `?`, `**`, leading `/`, directory patterns, and `!` negation. An excluded parent directory must be re-included before its children.

Character classes and backslash-escaped patterns are not implemented; unsupported rules produce a notice and are not applied. Global Git excludes and `.git/info/exclude` are not read. This is a documented subset, not a complete Git emulator.

### Processing limits

- Maximum 10,000 selected files.
- ZIP: up to 50 MiB compressed and 200 MiB declared expanded size. The ZIP directory is checked before reading entry contents. Unsafe paths and UNIX symbolic links are skipped. Empty or unreadable archives are rejected. Nested archives are not expanded.
- Text content: UTF-8 and BOM-marked UTF-16; unknown extensions are inspected as potential text, up to 2 MiB per file and 40 MiB per scan (including ignore files).
- Unsupported, binary, over-budget, and unreadable content appears in scan coverage. Name/size checks still run where possible.
- Up to 20 matches per credential rule and 10 local-path matches per file. Scanning stops at approximately 5,000 findings and discloses remaining files as unscanned.
- Secret detection does not inspect image pixels, arbitrary binary formats, encrypted archives, obfuscated values, or every token vendor and programming syntax.

## Readiness verdict

The report uses deterministic local rules, not an AI model or remote service:

- **Do not upload yet**: a known credential/key pattern or file above GitHub's 100 MiB regular-Git limit was found.
- **Cannot confirm readiness**: unreadable/over-budget content, nested archives, unsafe skipped entries, coverage notices, or an empty inspected scope prevent a useful verdict.
- **Review before uploading**: possible literal credentials, environment files, large-file warnings, or credential-store filenames need a human decision.
- **No blockers detected in this scan**: no blocking patterns or warnings were found within the inspected scope. This is not a guarantee of safe publication.

Ordinary binary/media assets are reported separately from failed text reads. Their contents are outside the text scan; they are never represented as content-inspected. Excluded files and Git history remain outside every verdict.

GitHub's [regular file limit](https://docs.github.com/en/repositories/working-with-files/managing-large-files/about-large-files-on-github) differs from the configurable warning threshold and from browser-based upload limits.

## Tests

```sh
node --test
```

The automated suite covers the scan pipeline, secret redaction, line numbers, placeholder handling, environment values, ignore precedence, nested rules, read failures, text limits, actual ZIP compression/decompression, corrupted archives, traversal paths, symbolic links, and archive-size guards.

A GitHub Actions workflow runs tests on Windows and Ubuntu after a push or pull request. It requires no project secrets. The release was verified locally and in GitHub Actions on Windows and Ubuntu.

## Publish on GitHub Pages

1. Create a repository, for example `repocheck`.
2. Upload **the contents of this folder to the repository root**, including `.nojekyll`, `vendor/`, and the JavaScript modules. Do not upload the release ZIP as the website source.
3. In the repository, go to **Settings > Pages**.
4. Under **Build and deployment**, select **Deploy from a branch**.
5. Select your branch (usually `main`) and **/(root)**, then save.
6. Wait for GitHub to show the published URL, then add it to the repository's **About > Website** field and README.

There is no build command, database, API token, or GitHub OAuth configuration. Relative asset paths support project URLs such as `https://username.github.io/repocheck/`.

See [GitHub's publishing-source guide](https://docs.github.com/en/pages/getting-started-with-github-pages/configuring-a-publishing-source-for-your-github-pages-site). The live project is published at [ryanw506.github.io/repocheck](https://ryanw506.github.io/repocheck/).

## Source layout

| File | Purpose |
| --- | --- |
| `index.html`, `styles.css` | Interface and dark theme |
| `app.js` | File selection, scan controls, results, JSON export |
| `engine.js` | Scan orchestration, ignore loading, read budgets, coverage |
| `detection.js` | File classification, credential matching, placeholders, duplicate suppression |
| `assessment.js` | Readiness verdict and scope explanations |
| `intake.js` | Individual files, folder selection, directory drag-and-drop |
| `scanner.js` | Detection rules and ignore-pattern matching |
| `archive.js` | ZIP directory validation and lazy content reads |
| `server.cjs` | Local preview server, bound to loopback |
| `tests/` | Automated tests |
| `vendor/` | JSZip 3.10.1 and its license |

## License

Copyright (c) 2026 [ryanw506](https://github.com/ryanw506). Project code is MIT licensed. JSZip is used under its MIT option; its full upstream license is included in `vendor/JSZip-LICENSE.md`.
