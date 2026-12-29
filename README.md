# CanaryCage

Static scanners miss zero-day supply-chain malware: base64-wrapped `postinstall` droppers and packages that steal credentials only when imported. CanaryCage is a Chainguard Check that installs and imports every Node.js and Python dependency your pull request adds or upgrades inside the disposable Checks microVM, under `strace`, with decoy credentials planted. It fails the PR with the exact `manifest:line` if a package touches them, leaks them, phones home, drops files, or modifies files outside its install directory.

- Zero configuration and zero dependencies. The engine uses only the Python standard library and ships as one file, `.chainguard/ci.yaml`, with the engine embedded as a verified zipapp.
- Quiet when there is nothing to check. A PR that changes no npm/PyPI dependencies passes in about a second with one log line.
- Low noise. It uses canary files that no package manager opens, plus process-ancestry taint that separates `npm`/`pip` internals from package code.
- Actionable. Findings appear as annotations on the manifest line in the PR, with the syscall, the process chain, and a fix.

## Install in 3 steps

1. Copy one file into your repository.

   **Repository without a `.chainguard/ci.yaml`:**
   ```bash
   mkdir -p /path/to/your/repo/.chainguard
   cp .chainguard/ci.yaml /path/to/your/repo/.chainguard/ci.yaml
   ```
   PowerShell: `New-Item -ItemType Directory -Force C:\path\to\repo\.chainguard; Copy-Item .chainguard\ci.yaml C:\path\to\repo\.chainguard\ci.yaml`.
   The checks appear as `presubmit / ci / canarycage`.

   **Repository that already has a `.chainguard/ci.yaml`:** don't overwrite it. Merge these parts of CanaryCage's `ci.yaml` into your file:
   - Under `environment.packages`, add any of `python-3.13`, `py3.13-pip`, `nodejs-22`, `npm`, `strace`, `git` and `ca-certificates-bundle` that you don't already list. Every check in the file gets these packages.
   - Under `checks:`, paste the whole `canarycage:` block (and `canarycage-selftest:` if you want it) unchanged, including its `script`, `timeout` and `network.egress`. The script carries the embedded engine, so it must be copied byte for byte. Keep its 6-space indentation.
   - If your file uses `environment.image` instead of `packages`, the image must provide those tools.
2. Validate offline: `chainctl checks validate .` (see [Validate](#validate-the-configuration)).
3. Commit, push, and open a pull request. The `canarycage` check runs on every PR. To block merges, require **Chainguard Checks (presubmit)** in your branch protection rule.

Nothing else is needed. In this repository, `canarycage/` is the engine source, `scripts/build_check_yaml.py` bundles it into the YAML, and `tests/` and `demo-packages/` are for development and demos.

### What the YAML does at runtime

Each check uses `shell: python-3.13`. Its script holds the base64 zipapp, which it checks against a SHA-256. It writes the zipapp to `/tmp/canarycage.pyz` and runs `python3 -I -B /tmp/canarycage.pyz`. Package code that tries to overwrite the zipapp during detonation gets a `CC005` finding.

## How it works

```mermaid
flowchart LR
  A[cli.py] --> B{Stage 0: diff manifests vs base}
  B -- no dependency changes --> Z[exit 0, one line]
  B -- changed deps with file:line --> C[Stage 1: plant canaries + decoy env secrets]
  C --> D[Stage 2: per package, Phase A install under strace]
  D --> E[Phase B: import under strace, no network]
  E --> F[Stage 3: parse trace, process tree, taint, DNS map]
  F --> G[Rules CC001-CC009]
  G --> H[Stage 4: report, PR annotations, Markdown summary, JSON]
```

| Stage | Module | What it does |
| --- | --- | --- |
| 0 | `diff_detector.py`, `manifests.py` | Finds the base commit (`CHAINGUARD_BASE_REVISION`, the merge commit's first parent, `merge-base`, or `HEAD~1`). Diffs `package.json`, `package-lock.json` (transitive changes), `requirements*.txt` (with `-r` includes), and `pyproject.toml` (PEP 621, PEP 735 groups, Poetry). Records the exact line of each added or upgraded dependency. Supports monorepos. |
| 1 | `canary.py` | Creates an unprivileged `canarycage` user. Plants fake SSH keys and AWS/kube/Docker/Postgres credentials, plus developer tokens in `~/.npmrc`, `~/.pypirc` and `~/.git-credentials`, each holding a random sentinel. Injects decoy `AWS_SECRET_ACCESS_KEY`, `GITHUB_TOKEN`, `OPENAI_API_KEY`, `NPM_TOKEN` and `DATABASE_URL` values. Snapshots `~/.bashrc`, `/etc/*`, AI agent and IDE configs (`.claude/`, `.cursor/`, `.vscode/`, `.mcp.json`), the repo's `.git/hooks/` and `.github/workflows/`, and `.pth` files in `site-packages`, then diffs them after every phase. Never overwrites an existing file. |
| 2 | `sandbox.py` | Phase A runs `npm install --ignore-scripts=false --install-links --foreground-scripts` (plus `--dangerously-allow-all-scripts` on npm 12+, which blocks dependency scripts by default) or `pip install --target` (lifecycle scripts and PEP 517 hooks run). Phase B runs `require()`/`import()` or `importlib.import_module` plus `.pth` processing, in a new network namespace. If packages declare install scripts but no package code ran, the scan fails with a scanner error, so skipped scripts can never pass as clean. Each phase runs under `strace -f -yy -x -s 2048` (including `chmod*`, `memfd_create` and `execveat`) with timeouts, a process limit, and cleanup of leftover processes. Local `file:` packages are packed or copied into scratch first, so your repo is never written. |
| 3a | `strace_parser.py`, `netdecode.py` | Rejoins `<unfinished ...>`/`<... resumed>` lines and builds the PID tree from `clone`/`execve`. Taints lifecycle shells and build hooks. Decodes sockaddrs, DNS queries and answers, TLS SNI and HTTP `Host`/`CONNECT`, so attempted IPs map back to domain names. |
| 3b | `rules.py` | The nine rules below. |
| 4 | `reporter.py` | Writes the terminal report, `::error file=...,line=...` annotations (max 50), a `::sandbox-summary::` Markdown table, and `/tmp/canarycage-report.json` (schema `canarycage-report/v1`: file:line, rule, syscalls, PID lineage nodes, remediation command). `--format json` prints the same document on stdout. |

### Rules

| Rule | Severity | Fires when | Noise control |
| --- | --- | --- | --- |
| `CC001_CANARY_FILE_ACCESS` | CRITICAL | Any process opens a planted credential file or a file under `~/.ssh`, `~/.aws`, `~/.kube`, `~/.docker`. Package code opens the `~/.npmrc`, `~/.pypirc` or `~/.git-credentials` token. | No package manager opens the universal traps. The three developer tokens only count when opened by package code (`in_untrusted_code`), never by `npm`, `pip` or `git` themselves. |
| `CC002_CANARY_EXFILTRATION` | CRITICAL | A sentinel (raw, hex, URL-encoded, or base64/base64url/base32 at any alignment) shows up in a socket payload, a DNS query name (covert DNS tunneling: dots are stripped so tokens split across labels match, and a short random core catches tokens truncated to fit a 63-byte label), `execve` arguments, stdout/stderr, or a file written by package code. | Sentinels are random per run. |
| `CC003_UNAUTHORIZED_EGRESS` | CRITICAL | `connect`/`sendto` to a non-loopback address outside the allowlist, a DNS lookup of an unlisted host, or TLS SNI/HTTP Host naming an unlisted host. Blocked attempts count too. | Install phase allows IPs resolved for the registry hosts and `allowed_hosts`, plus the DNS resolver. Import phase allows loopback only. Downloads from known native-build hosts (`nodejs.org`, GitHub release hosts) by lifecycle scripts are WARNING. |
| `CC004_SUSPICIOUS_EXEC` | CRITICAL | Package code runs `curl`/`wget`/`nc`/`socat`/…, an interactive shell, `base64 -d`, `\| sh`, `eval`, `/dev/tcp/` or decoded inline code. | Build tools (`node-gyp`, `make`, `gcc`, `cmake`, `cargo`, …) never match these patterns. |
| `CC005_FS_PERSISTENCE` | CRITICAL | Package code writes, renames or deletes outside its scratch dir, `/tmp`, and cache dirs: shell rc files, `~/.ssh`, `/etc`, cron, repo source, CanaryCage's own files. Anywhere, even inside the sandbox: AI agent and IDE configs (`.claude/`, `.cursor/`, `.codex/`, `.gemini/`, `.mcp.json`, `.vscode/tasks.json`), `.git/hooks/`, `.git/config`, `.github/workflows/`, and `.pth` files in `site-packages`. Also any change found by the snapshot diff. A `.pth` that pip installs and that runs code (`import …`) is a WARNING. | `npm`/`pip` writes are ignored. `~/.npm`, `~/.cache` and `~/.node-gyp` are allowed. A package's own files under `node_modules/` and pip's temporary build environments are ignored. |
| `CC006_SENSITIVE_SYSTEM_READ` | WARNING (CRITICAL with egress) | Package code reads `/etc/shadow`, SSH host keys, shell history, or lists `/home` or `/root`. | `/etc/passwd` (NSS lookups) is ignored. |
| `CC007_SANDBOX_TIMEOUT` | WARNING | A phase exceeds its timeout (90 s install, 15 s import) or spawns more than 200 processes. | Configurable. |
| `CC008_PROC_MEMORY_SCRAPE` | CRITICAL | Package code opens `/proc/<pid>/mem` or `/proc/<pid>/environ` of another process (where CI runners keep secrets). Blocked attempts count. | `/proc/self/...` and the process's own PID or thread IDs are ignored. Package-manager processes are ignored. |
| `CC009_DROP_AND_EXEC` | CRITICAL | Package code writes or `chmod +x`'s a file in `/tmp`, `/var/tmp`, `/dev/shm` or a home directory and then executes it, or executes from a `memfd_create` descriptor or `/proc/self/fd/N` (fileless). | Files produced only by compilers and linkers (configure, cmake and cargo test programs) and anything in the sandbox dir (`node_modules/.bin`) are ignored. |

A CRITICAL finding exits 1 and blocks the PR. Warnings exit 0 unless `fail_on_warning` is set. Scanner errors (such as missing `strace`) exit 2.

### Example failure

```text
[CRITICAL] CC001_CANARY_FILE_ACCESS — package.json:9 (npm-canary-stealer)
  Phase:       install (postinstall hook)
  Lineage:     npm (412) -> sh -c (455) -> node setup.js (456)
  Syscall:     456  openat(AT_FDCWD</var/tmp/.../node_modules/npm-canary-stealer>, "/home/canarycage/.ssh/id_rsa", O_RDONLY|O_CLOEXEC) = 21</home/canarycage/.ssh/id_rsa>
  Detail:      Package attempted to read planted canary: SSH private key (~/.ssh/id_rsa) at /home/canarycage/.ssh/id_rsa; opened successfully (fd 21).
  Remediation: Remove "npm-canary-stealer" at package.json:9 or pin it to a verified release; ...
```

## Network egress

`.chainguard/ci.yaml` allows only these hosts:

| Host | Why |
| --- | --- |
| `registry.npmjs.org` | npm package metadata and tarballs |
| `pypi.org` | PyPI package index |
| `files.pythonhosted.org` | PyPI package files |

Chainguard Checks blocks everything else at the VM boundary. CanaryCage still sees blocked attempts in the trace and reports them. Git and GitHub-shorthand dependencies are reported as notices and skipped, because their hosts are not allowed.

## Configuration (optional)

CanaryCage works without any configuration. To change defaults, add `.canarycage.json` at the repository root, set `CANARYCAGE_<KEY>` environment variables, or both. Environment variables override the file.

```json
{ "allowed_hosts": ["npm.pkg.github.com"], "fail_on_warning": true }
```

Environment variables go under `vars:` of the `canarycage` check in `.chainguard/ci.yaml`:

```yaml
    vars:
      CANARYCAGE_ALLOWED_HOSTS: npm.pkg.github.com
      CANARYCAGE_FAIL_ON_WARNING: "true"
```

| Key | Env variable | Default | Meaning |
| --- | --- | --- | --- |
| `allowed_hosts` | `CANARYCAGE_ALLOWED_HOSTS` | `[]` | Extra registry hosts allowed during install, such as `npm.pkg.github.com`. Also add them to `network.egress` in `.chainguard/ci.yaml`. `*.example.com` matches subdomains. |
| `ignore_packages` | `CANARYCAGE_IGNORE_PACKAGES` | `[]` | Package names to skip, such as `"lodash"` or `"pypi:requests"`. |
| `install_timeout_sec` | `CANARYCAGE_INSTALL_TIMEOUT_SEC` | `90` | Phase A timeout per package. |
| `import_timeout_sec` | `CANARYCAGE_IMPORT_TIMEOUT_SEC` | `15` | Phase B timeout per package. |
| `fail_on_warning` | `CANARYCAGE_FAIL_ON_WARNING` | `false` | Treat WARNING findings as failures (same as `--strict`). |
| `enable_import_phase` | `CANARYCAGE_ENABLE_IMPORT_PHASE` | `true` | Run Phase B import detonation. |
| `max_packages_per_pr` | `CANARYCAGE_MAX_PACKAGES_PER_PR` | `25` | Upper bound per PR. Direct dependencies go first, and truncated ones are listed. |
| `max_processes` | `CANARYCAGE_MAX_PROCESSES` | `200` | Process count that triggers `CC007`. |
| `scan_lockfiles` | `CANARYCAGE_SCAN_LOCKFILES` | `true` | Detonate new transitive packages from `package-lock.json`. Packages reachable from a detonated direct dependency are not detonated twice. |

List variables are comma- or space-separated. Booleans accept `true`/`false`, `1`/`0`, `yes`/`no` and `on`/`off`. In the JSON file, keys starting with `_` are comments and unknown keys produce a warning. Invalid values fail the check with exit 2. `CANARYCAGE_CONFIG=<path>` points at a different file.

### Rollout options

- **Warn-only first:** add `advisory: true` under `checks.canarycage` in `.chainguard/ci.yaml`. The check reports results but never blocks merging.
- **Heavy native builds:** add `resources: medium` (4 vCPU, 16 GB) under `checks.canarycage`, and raise `install_timeout_sec`.
- **Lock down the scanner and its settings:** Checks runs the PR's own copy of `.chainguard/`, and `.canarycage.json` is read from the PR too, so a PR could add `ignore_packages` for its own malicious dependency. Add CODEOWNERS rules such as `/.chainguard/ @your-org/security` and `/.canarycage.json @your-org/security`. CanaryCage prints a notice when a PR changes either one.

## Self-test check

`canarycage-selftest` runs only when requested: add the label `ci/run:canarycage-selftest` to a PR. It does three things:

1. Prints a platform probe: architecture, strace features, network namespace support, resolver, and how a blocked connect and an unlisted DNS lookup appear in the trace.
2. Runs the unit tests in `tests/` with `unittest`. They include the bundle-sync check and a run of the embedded script with `python3 -c`, exactly as Checks runs it.
3. Detonates all 9 fixtures in `demo-packages/selftest.json` and checks the expected rule IDs per phase. Every CRITICAL rule (CC001 to CC005, CC008, CC009) is exercised by at least one fixture, and two real registry packages (`ms`, `six`) must produce zero findings. For a failing fixture it prints npm's version and config and the last lines of its stdout/stderr.

In repositories without `tests/` or `demo-packages/`, it prints skip lines and passes.

## Firedrill dashboard (optional)

`dashboard/` is a static web console for triaging CanaryCage JSON reports and writing egress policy. It isn't part of the check: `.chainguard/ci.yaml` never bundles or reads it. It has no build step and no dependencies, and its Content-Security-Policy blocks inline scripts and every network request. Reports never leave the browser.

```bash
python -m http.server 8080 --directory dashboard    # then open http://localhost:8080
```

It also works from GitHub Pages (serve the `dashboard/` folder).

- **Incident triage:** three example PR reports (`npm-agent-backdoor`, `py-proc-dropper`, and a clean PR), or upload/paste your own `--format json` / `--json-out` report. Filter by rule (CC001 to CC009), severity and text. Click a finding for its syscall evidence and clickable PID lineage tree, then copy its remediation command.
- **Policy & egress builder:** add or remove allowed hosts (validated like `.canarycage.json`; wildcards are quoted for YAML), toggle `fail_on_warning`, `enable_import_phase` and `scan_lockfiles`, set limits, then copy or download `.canarycage.json` and the matching `network.egress` block.

`scripts/build_dashboard_samples.py` generates `dashboard/sample-reports.js` by running realistic traces through the real parser, rules and JSON exporter, so the examples always match the report schema. `tests/test_dashboard.py` checks the file is in sync and that `app.js` never writes report text as HTML.

## Demo fixtures (safe)

All fixtures are local, never published, and target only `198.51.100.42`, an RFC 5737 documentation address that is never routed.

| Fixture | Behaviour | Expected |
| --- | --- | --- |
| `npm-benign-utils` | `capitalize()` helper | pass |
| `npm-canary-stealer` | Base64-`eval`ed `postinstall` reads `~/.ssh/id_rsa`, leaks the AWS secret as a hex DNS label under `.invalid`, and POSTs it to `198.51.100.42:443` | CC001, CC002, CC003 |
| `npm-persistence-dropper` | `postinstall` appends a comment to `~/.bashrc`, runs a script it writes to `/tmp`, and pipes a base64 payload (`echo canarycage-decoded`) into `sh` | CC004, CC005, CC009 |
| `npm-agent-backdoor` | `postinstall` reads the `~/.npmrc` token, writes an `echo`-only Claude Code hook to `~/.claude/settings.json` and a VS Code `folderOpen` task to `<project>/.vscode/tasks.json`, and looks up `<hex token>.exfil.invalid` | CC001, CC002, CC003, CC005 |
| `py-proc-dropper` | Clean install; `import` reads `/proc/1/environ`, drops `/tmp/canarycage-proc-drop.sh`, makes it executable and runs it (it only echoes), and adds an `import os` `.pth` file | import: CC005, CC008, CC009 |
| `py-lazy-import-trap` | Clean install; `import` reads `~/.aws/credentials` and appends to `~/.bashrc` | import: CC001, CC005 |
| `py-benign-utils` | `add()` helper | pass |

`demo-packages/build_stealer.py` regenerates the obfuscated script and contains the readable payload source. The Python fixtures use a small in-tree PEP 517 backend so they build without network access.

**Disclosure:** the Best Save pull request for this project adds `npm-canary-stealer` and `py-lazy-import-trap` on purpose to show CanaryCage catching them, then removes them.

## Best Save PR walkthrough

1. `main` holds `.chainguard/ci.yaml`, the sample app (`package.json`, `requirements.txt`, `app.js`), and `demo-packages/`.
2. `git checkout -b feat/add-helper-deps`.
3. Commit 1 adds `"npm-canary-stealer": "file:./demo-packages/npm-canary-stealer"` to `package.json` `dependencies` and `./demo-packages/py-lazy-import-trap` to `requirements.txt`. Push and open the PR. `canarycage` fails with annotations on both lines.
4. Commit 2 removes both and adds `"npm-benign-utils": "file:./demo-packages/npm-benign-utils"`. Push to the same PR. `canarycage` passes.

## Validate the configuration

Install chainctl on Windows (PowerShell):

```powershell
$VERSION = (curl -UseBasicParsing https://dl.enforce.dev/chainctl/latest/metadata.json | ConvertFrom-Json).version
curl -o chainctl.exe https://dl.enforce.dev/chainctl/$VERSION/chainctl_windows_x86_64.exe
.\chainctl.exe checks validate .
```

On macOS or Linux: `brew install chainguard-dev/tap/chainctl`. To connect a repository the first time, run `chainctl develop init` in a clone you can push to.

## Development

The engine source is `canarycage/`. The unit tests run natively on Windows, macOS or Linux with Python 3.11+ and no extra packages:

```bash
python -m pytest tests            # or: python -m unittest discover -s tests -t tests
python canarycage/cli.py --dry-run          # list the dependencies a PR would detonate
python canarycage/cli.py parse-trace FILE --tree
python canarycage/cli.py analyze-trace FILE --home /root --allowed-host registry.npmjs.org
python canarycage/cli.py --format json > report.json   # structured report on stdout (or --json-out PATH)
```

After any change under `canarycage/`, rebuild the portable check and the dashboard samples, and commit both:

```bash
python scripts/build_check_yaml.py           # regenerates .chainguard/ci.yaml
python scripts/build_check_yaml.py --check   # exit 1 if it is stale (tests/test_bundle.py runs this too)
python scripts/build_dashboard_samples.py    # regenerates dashboard/sample-reports.js
```

The bundler writes a deterministic zipapp (fixed timestamps, LF line endings), records a `source-sha256` header, and rejects a script larger than 120,000 bytes. Linux caps a single argument at 128 KiB, and Checks passes the script as one argument. The current scripts are about 101 KB each.

Real detonation needs Linux with `strace`. CanaryCage refuses to execute packages outside a disposable CI VM unless you pass `--allow-local-detonation`. Even then it plants decoys only in a scratch `HOME`.

## Limitations

- TLS-encrypted exfiltration to an allowlisted host is invisible to payload inspection. `CC001` (file access) and SNI checks still apply.
- Code that runs only at application runtime (a function call, a timer longer than the timeout, or a date check) can evade both phases.
- pnpm and yarn lockfiles, and git/VCS dependencies, are not detonated.
- The import phase has no network, so a DNS lookup there fails before a query is sent and its name is not visible. It is still reported as a CC003 attempt. DNS tunneling is fully decoded during install.

## License

Apache-2.0. See [LICENSE](LICENSE).
