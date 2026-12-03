## Problem
<!-- What is wrong or missing? Link the issue. -->

## Change and justification
<!-- What does this PR do and why this approach? -->

## Scope
<!-- Files/areas touched. Anything intentionally NOT included. -->

## Tests run
- [ ] `gofmt -l .` is empty
- [ ] `go vet ./...`
- [ ] `go test -mod=vendor -count=1 ./...`
- [ ] Installer/packaging changes: `install/dist.sh` + `test/dist001/run-local.sh`
<!-- Paste relevant results. Do not paste secrets. -->

## Security impact
- [ ] No control is weakened (permissions, fail-closed, redaction, approval flow, installer refusals)
- [ ] No credentials, real configs or personal data in the diff
<!-- Describe any new attack surface or changed trust boundary. -->

## Compatibility
<!-- Policy/catalog/config formats, CLI contracts, upgrade/rollback. -->

## Documentation
- [ ] Updated (or not needed)
- [ ] CHANGELOG entry (if user-visible)

- [ ] My commits are signed off (`git commit -s`) and I have the right to contribute this under Apache-2.0
