# Pre-publication secrets and private-data audit (OSS-001)

Scope: the sanitized publication repository (tracked files, full Git history of every ref, vendored code, tests/fixtures, docs, scripts, workflows), the compiled executables and the release package. Values are never printed here: only paths, categories and counts.

## Method
- `tools/secret-scan.sh` (in the repository, also run by CI): regex categories (PEM private keys, Brevo/AWS/GitHub/Slack tokens, URLs with credentials, secret-like assignments, personal paths, personal e-mail addresses), file names (`.env*`, `*.pem`, `*.key`, `*.p12`, `*.bak`, `accounts.d/`, `credentials/`, backups), files over 12 MB; tree and every commit of every ref. A negative control (fake secrets planted in a throwaway clone) is flagged correctly.
- Explicit checks on the package and each executable: personal paths, client names, personal e-mail addresses, private key headers.
- CI additionally runs **gitleaks** (pinned release, checksum-verified) and **govulncheck**; neither could be executed in the development environment for this report, so they are **not** part of the results below until the first CI run.

## Results
| Check | Result |
|---|---|
| Secrets in tracked files and history (1 commit) | none; two known synthetic fixtures are allow-listed with a reason (a PEM-shaped test string whose content decodes to a fixture text, and an invented credential in a negative validation test) |
| Sensitive file names / backups / large binaries | none; the historical 11.9 MB development binary is not in this history |
| Personal paths, client names, personal e-mail | none in the tree, history, package or executables |
| Git author metadata | neutral author (`dist@invalid`); the private development history and its author e-mail addresses are not published |
| `vendor/` | PEM and token patterns searched separately (the scanner excludes vendored code): none; vendored code is unmodified |
| Executables | no personal paths (built with `-trimpath -buildvcs=false`) |

## DIST-001 findings re-checked
| Earlier finding | Status |
|---|---|
| Client alias and technical user names in two ADM docs | **resolved**: the docs are not in the publication repository |
| `/home/<user>` paths in 36 files | **resolved** for paths; test fixtures now use a generic `/home/operator` |
| Historical `secexctl` binary (11.9 MB) with embedded paths | **resolved**: independent history; no such blob |
| Backup directory of the development tree | **not versioned, not exported** (whitelist) |
| Username in a diagnostic message of `secure-executor-ctl` (check W06) and in some test fixtures | **open, low**: the string "slim" (a first-name-like Unix user) remains in that message, which is compiled into `secure-executor-ctl` and the daemon binary string table, and in fixtures. Removing it needs a Go change (a new candidate, RC4); decision for the Product Owner |

## Residual risks
- Pattern- and rule-based scanning cannot prove absence of every secret; entropy-based review by gitleaks in CI complements it.
- GitHub keeps forks/caches: once published, anything leaked cannot be recalled; rotate first (see `GITHUB-PUBLICATION.md` §8).
- Documentation intentionally contains example names (`lab-pg`, `lab_reader`, `claude-worker`, `operator`) and loopback addresses only.
