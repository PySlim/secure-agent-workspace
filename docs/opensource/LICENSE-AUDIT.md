# License and ownership audit (OSS-001)

Scope: the sanitized distribution repository (the tree that would be published as `main`), its vendored dependencies and the release package. Statement of facts as verified on 2026-11-24; this is an engineering review, not legal advice.

## 1. Project license
Apache License, Version 2.0 — the official text from <https://www.apache.org/licenses/LICENSE-2.0.txt> is in `LICENSE`, byte for byte (SHA-256 `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30`). It is neither paraphrased nor modified (the appendix template is not filled in).
`NOTICE` carries the attribution notice and the third-party list. Per-file license headers are **not** added (optional under Apache-2.0; adding them to every file would change sources and therefore release binaries).

## 2. Ownership of the source code (needs the author's attestation)
- The development history has 80 commits under one human author identity (two e-mail addresses of the same person); no other human contributor exists. No third-party patches were merged.
- 72 of the 80 commits carry a `Co-Authored-By` trailer for an AI coding assistant (Claude). Copyright treatment of AI-assisted output is jurisdiction-dependent and unsettled. **The Product Owner must decide and attest that they have the right to license the whole work under Apache-2.0** (and that no employer or client holds rights over it). This review cannot verify it.
- No files copied from other projects were found in the project's own code (search for copyright/license notices, SPDX tags, "adapted from/copied from" in `cmd/`, `internal/`, `install/`, `test/`, `skill/`, `examples/`, `docs/`: no hits).
- **Copyright holder name:** not inventing one. `NOTICE` says "The Secure Executor contributors". The Product Owner may replace it with a legal name; that is a one-line change.
- Names of third-party products (Brevo, PostgreSQL, Oracle, Claude Code) are used descriptively. The README states there is no affiliation.

## 3. Dependencies
Classification: **distributed** = linked into the release binaries and shipped as vendored source; **build** = needed to build; **development/CI** = not distributed.

| Component | Class | License | Obligation | Handled by |
|---|---|---|---|---|
| github.com/jackc/pgx/v5 v5.14.1 | distributed | MIT | keep copyright + permission notice | `vendor/…/LICENSE`, `licenses/` in package, `THIRD_PARTY_NOTICES.md` |
| github.com/jackc/pgpassfile v1.0.0 | distributed | MIT | same | same |
| github.com/jackc/pgservicefile (2024-06-06) | distributed | MIT | same | same |
| github.com/sijms/go-ora/v3 v3.0.1 | distributed | MIT (Samy Sultan) | same; **contains `network/security/md4/` copied from the Go standard library (BSD-3-Clause, © The Go Authors)** | noted in `NOTICE`/`THIRD_PARTY_NOTICES.md`; Go BSD text shipped with x/text |
| github.com/emersion/go-imap/v2 v2.0.0-beta.10 | distributed | MIT | keep copyright + permission notice | same |
| github.com/emersion/go-message v0.18.2 | distributed | MIT | same | same |
| github.com/emersion/go-sasl (2024-10-20) | distributed | MIT | same | same |
| golang.org/x/net v0.65.0 (`html` only) | distributed | BSD-3-Clause + Go patent grant | as x/text | `licenses/`, including `PATENTS` |
| golang.org/x/text v0.45.0 | distributed | BSD-3-Clause + Go patent grant | reproduce copyright, conditions, disclaimer in binary redistribution; ship `PATENTS` | `licenses/` (the package builder now also copies `PATENTS`) |
| Go toolchain / standard library (go1.27.5) | build + linked into binaries | BSD-3-Clause | notice in binary redistributions | `THIRD_PARTY_NOTICES.md` |
| gitleaks, govulncheck, GitHub Actions (checkout, setup-go, dependency-review) | development/CI | MIT / BSD-3 / MIT | not redistributed | referenced by pinned version in workflows |

All distributed dependencies are permissive licenses compatible with Apache-2.0 and redistribution in source and binary form. No GPL/LGPL/AGPL/SSPL or "no-commercial" licenses were found among them. The Oracle connector uses the pure-Go driver go-ora; no Oracle client library or Oracle-owned code is included. Unicode data tables inside x/text are covered by its BSD license; no separate Unicode license file is present in the vendored copy.

Vendored sources are unmodified (`go mod vendor`); CI and `CONTRIBUTING.md` forbid hand edits.

## 4. Other content
- Skills (`skill/brevo`, `skill/db`), examples, guides and scripts are original works of the project.
- Test fixtures are synthetic (see `docs/opensource/SECRETS-AUDIT.md`).
- The Contributor Covenant text in `CODE_OF_CONDUCT.md` is © its authors, licensed CC BY 4.0, attributed in the file.

## 5. Findings
| # | Finding | Severity | Status |
|---|---|---|---|
| L1 | Author attestation of rights, incl. AI-assisted portions | Pre-publication condition | **Resolved (2026-12-03):** the author attests the project is their own work, made on their own time and equipment, with no employer or client rights, and licenses it under Apache-2.0; AI assistance (Claude) is acknowledged in the commits |
| L2 | Copyright holder wording in `NOTICE` | Low | Open: optional change |
| L3 | go-ora's embedded Go MD4 needs the Go BSD notice | Low | Fixed (documented) |
| L4 | `PATENTS` of x/text not copied into packages | Low | Fixed in `install/dist.sh` |
| L5 | Go module path is `example.com/secure-executor` (placeholder), not the GitHub path | Low | Open: changing it touches every import and all binaries (would require RC4); not needed for binary distribution |

No component of unknown provenance or unaccredited rights was found. **No license blocker for publication** (L1 resolved).
