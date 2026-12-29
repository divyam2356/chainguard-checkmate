# CanaryCage

CanaryCage is a Chainguard Check that catches malicious npm and Python dependencies before they merge: it installs and imports every package a pull request adds or upgrades inside an isolated Chainguard microVM, with decoy credentials planted, and fails the PR on the exact `manifest:line` if the package misbehaves. It's built for engineering teams, open-source maintainers, and any repository that accepts pull requests from coding agents, where a brand-new malicious package has no CVE for `npm audit` or `pip-audit` to find.

## What It Catches

| Rule | Threat | What triggers it |
| --- | --- | --- |
| `CC001` | Credential and token theft | Reading planted `~/.npmrc`, `~/.pypirc`, `~/.git-credentials`, `~/.ssh/*`, `~/.aws/credentials`, `~/.kube/config`, `~/.docker/config.json` |
| `CC002` | Covert exfiltration and DNS tunneling | A decoy secret (raw, hex, URL or base64/base32 encoded) in network traffic, a DNS query name, process arguments or output |
| `CC003` | Unauthorized egress | Connections or DNS lookups to anything other than the package registries; any network use at import time |
| `CC004` | Suspicious shell execution | `curl`/`wget`/`nc`, `base64 -d \| sh`, `/dev/tcp`, `eval` of decoded data |
| `CC005` | Persistence and backdoors | Writes to AI-agent and IDE configs (`.claude/`, `.cursor/`, `.mcp.json`, `.vscode/tasks.json`), git hooks, CI workflows, shell rc files, and Python `.pth` startup hooks |
| `CC006` | Sensitive system reads | Reading `/etc/shadow`, SSH host keys, shell history, or listing home directories |
| `CC007` | Resource abuse | An install or import that runs past its timeout or spawns more than 200 processes |
| `CC008` | `/proc` memory scraping | Opening another process's `/proc/<pid>/environ` or `/proc/<pid>/mem`, where CI runners keep secrets |
| `CC009` | Drop-and-execute | Writing or `chmod +x`-ing a file in `/tmp`, `/var/tmp`, `/dev/shm` or a home folder and running it; fileless `memfd` execution |

Both install-time code (`postinstall`, build hooks) and import-time code are executed, so a package that stays quiet until it's imported is still caught. New or upgraded transitive packages in `package-lock.json` are detonated too, and reported on their exact lockfile line.

## Add CanaryCage to Your Repo

**No `.chainguard/ci.yaml` yet:** copy this repository's file as-is. No edits are needed.

```bash
mkdir -p your-repo/.chainguard
cp chainguard-checkmate/.chainguard/ci.yaml your-repo/.chainguard/ci.yaml
```

Commit and open a pull request. The check appears as `presubmit / ci / canarycage`. A PR that changes no npm or Python dependencies passes quietly in about a second. To block merges on findings, require **Chainguard Checks (presubmit)** in your branch protection rule.

**Already have a `.chainguard/ci.yaml`:** keep your file and merge two things into it.

1. Under `environment.packages`, add any of these you don't already list: `python-3.13`, `py3.13-pip`, `nodejs-22`, `npm`, `strace`, `git`, `ca-certificates-bundle`.
2. Under `checks:`, append the whole `canarycage:` block unchanged. If `checks:` is the last top-level key in your file, this does it:

   ```bash
   awk '/^  canarycage:$/{p=1} p' chainguard-checkmate/.chainguard/ci.yaml >> your-repo/.chainguard/ci.yaml
   ```

Then run `chainctl checks validate .` in your repository. It should print `ok: the document lowers`.

## Configuration (Optional)

**Private registries.** Two layers enforce egress, so a private registry needs one line in each:

```yaml
# .chainguard/ci.yaml, under checks.canarycage
    network:
      egress:
        - registry.npmjs.org
        - pypi.org
        - files.pythonhosted.org
        - npm.pkg.github.com        # added: lets the VM reach it
```

And in `.canarycage.json` at the repository root, which tells CanaryCage the traffic is expected:

```json
{ "allowed_hosts": ["npm.pkg.github.com"] }
```

**Warn-only rollout.** To report findings without blocking merges, add `policy: advisory` under `checks.canarycage` in `.chainguard/ci.yaml`. This replaces the older `advisory: true` key, which Chainguard Checks still accepts but marks as deprecated.

## Example Catch (Best Save)

[Pull Request #2](https://github.com/divyam2356/chainguard-checkmate/pull/2) adds two dependencies. CanaryCage blocked it and pinned the errors to `package.json:9` and `requirements.txt:2`:

- **`npm-agent-backdoor`** stole the decoy `~/.npmrc` token, tried to leak it through hex-encoded DNS tunneling (refused by the Chainguard egress firewall), and wrote backdoor hooks into `.claude/settings.json` and `.vscode/tasks.json`.
- **`py-proc-dropper`** installed cleanly, then on import read `/proc/1/environ`, wrote a `.pth` startup hook, and dropped and ran a script in `/tmp`.

The second commit replaced both packages, and the check turned green with zero findings.

> The flagged packages in PR #2 are safe local fixtures from `demo-packages/`, planted intentionally for this demonstration. They were never published, and their payloads are harmless.

## Optional Triage Dashboard

The [CanaryCage Firedrill dashboard](https://divyam2356.github.io/chainguard-checkmate/) lets you inspect CanaryCage JSON reports (process trees, syscall evidence) and generate egress configs. It's optional and runs entirely in your browser; you don't need it to run the Check.

## License

Apache-2.0. See [LICENSE](LICENSE).
