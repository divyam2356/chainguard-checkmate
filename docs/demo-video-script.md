# CanaryCage: 3-minute demo video script

## 0:00–0:30 — The problem
- On screen: `demo-packages/npm-canary-stealer/scripts/setup.js`, a single `eval(Buffer.from("...", "base64"))` line.
- Say: Static scanners grep for known-bad patterns. This postinstall is one line of base64, and the Python trap does nothing until it is imported. Chainguard Checks gives every PR a disposable microVM, so we can run the dependency and watch its syscalls.

## 0:30–1:45 — The Best Save PR
1. Show the diff of commit 1: one line in `package.json`, one line in `requirements.txt`.
2. Show the failed `presubmit / ci / canarycage` check and the red annotations on both manifest lines.
3. Open the log and point at, in order:
   - `CC001` for `~/.ssh/id_rsa`, with lineage `npm -> sh -c -> node setup.js`.
   - `CC003` for the blocked connection to `198.51.100.42:443`.
   - `CC002` for the AWS secret found in the DNS label and payload.
   - The import-phase `CC001`/`CC005` for `py-lazy-import-trap`, which passed install cleanly.
4. Push commit 2 (remove both, add `npm-benign-utils`). Show the check turning green.

## 1:45–2:30 — Portability
- Show a second, unrelated repository (Go or docs only) that contains only a copied `.chainguard/ci.yaml`.
- A README-only PR passes with one line: `No new or upgraded Node.js/Python dependencies in this PR. Skipping detonation.`
- A PR adding `ms` / `click` downloads from the allowlisted registry, detonates both phases, and passes with zero findings.

## 2:30–3:00 — Who it is for, and the architecture
- For any team taking npm or PyPI dependencies, and for coding agents that read the failure through `chainctl checks` and fix the manifest line.
- Recap: Python standard library only, zero configuration, five stages (diff, canaries, strace detonation, rules, report), and three egress hosts.
