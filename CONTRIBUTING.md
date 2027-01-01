# Contributing to Secure Executor

Thanks for your interest. Secure Executor is security-sensitive software in prerelease; the maintainer reviews every change. Keep contributions small and focused.

## Flow
1. Open an issue first for anything non-trivial (bug, design change, new feature). Features outside the current scope (new connectors, GUI, auto-update, telemetry, DDL, other platforms) are backlog and need maintainer agreement before you code.
2. Fork the repository and create a topic branch.
3. Make a focused change with tests.
4. Run locally: `gofmt -l .` (no output), `go vet ./...`, `go test -mod=vendor -count=1 ./...`; for installer or packaging changes also `install/dist.sh` and `test/dist001/run-local.sh`. The PostgreSQL connector's tests need Docker and its test image (`docker pull postgres:16-alpine`); without them they are skipped. Set `SECEX_PG_REQUIRE=1` to make them fail instead, as CI does.
5. Open a pull request against `main` using the template. A maintainer reviews; changes are merged after approval and green CI. External contributors do not receive admin rights automatically.

## Pull request requirements
Describe the problem and why the change is needed; its scope; tests run; **security impact**; compatibility (policy/catalog/config formats, CLI contracts); and documentation updates. Changes that weaken a security control (fail-closed behaviour, permission checks, redaction, approval flow, installer refusals) get explicit security review and may be declined.

## Rules
- Never commit credentials, keys, `.env` files, real configs, backups or customer data. CI runs a secret scan; use obviously fake fixtures.
- Dependencies are vendored (`go mod vendor`); new dependencies need justification and a license check (Apache-2.0-compatible, with attribution added to `NOTICE`/`THIRD_PARTY_NOTICES.md`).
- Do not modify `vendor/` by hand.
- Do not change the Go toolchain version or release scripts without discussion; builds must stay reproducible.
- Documentation: English is the primary language; Spanish text is welcome alongside. Keep terminology consistent (agent, approver, connection, prepared operation).

## Licensing of contributions
By submitting a contribution you agree it is licensed under the Apache License 2.0 (section 5 of the License), and you confirm you have the right to submit it (including that it is your own work or properly attributed, and that it was not copied from incompatibly licensed code). Please sign off your commits (`git commit -s`, Developer Certificate of Origin). If AI tools helped write the change, say so in the PR and review it yourself.

## Reporting vulnerabilities
Do not use issues or PRs. See [SECURITY.md](SECURITY.md).

## Conduct
This project follows the [Code of Conduct](CODE_OF_CONDUCT.md).
