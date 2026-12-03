# Release signing proposal: keyless Sigstore/Cosign via GitHub Actions

Status: **proposal only. Nothing is active**: the example workflow lives next to this file, outside `.github/workflows/`, so GitHub does not run it. No tag, release or signature exists.

## What it gives
Each release asset is signed with a short-lived certificate issued by Sigstore (Fulcio) to the *GitHub Actions workflow identity*, with no private key to store or leak; the signature is recorded in the public Rekor transparency log. A consumer verifies that the tarball was produced by this repository's release workflow at the tagged ref:
```
cosign verify-blob \
  --bundle secure-executor-0.3.0-rc3-linux-amd64.tar.gz.sigstore.json \
  --certificate-identity "https://github.com/PySlim/secure-executor/.github/workflows/release.yml@refs/tags/v0.3.0-rc3" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  secure-executor-0.3.0-rc3-linux-amd64.tar.gz
```
Keep the SHA-256 reference as well: it still helps users who do not install cosign, and the bundle does not replace the installer's own integrity checks.

## Design
- Trigger: push of a `v0.3.0-rc*` tag (maintainer-created); no `pull_request_target`, no secrets, `contents: read` by default; only the release job gets `contents: write` (create the pre-release) and `id-token: write` (OIDC for keyless signing).
- The job builds with the existing `install/dist.sh` (no second packaging system), checks the tag against the version, runs the secret scan, verifies `SHA256SUMS`, signs the tarball (and the `.sha256` and `REFERENCE.txt`) with `cosign sign-blob --bundle`, verifies the signature in the same run, then creates a **pre-release** with the assets.
- Actions are pinned to commit SHAs (cosign-installer v4.1.4, cosign v3.1.5 as of this writing); re-check versions before activating.
- Protect the identity: restrict who can create `v*` tags (tag ruleset) and require reviewer approval through a protected `release` environment, so a stolen account without approval cannot mint signed artifacts.

## Preconditions and caveats
1. **Repository visibility.** Keyless signing writes the repository identity (owner/repo, workflow, ref) into the *public* Rekor log and the certificate. Do it only once the repository is public (or accept that the name becomes public).
2. Tag rulesets and environments with required reviewers need a public repository or a paid plan.
3. The signature proves provenance (built by this workflow from this ref), not that the code is safe or audited.
4. Verification requires cosign and network access to the Sigstore trust root (or an offline-bundled root).
5. Rotate nothing: there are no keys. If the account or workflow is compromised, revoke by deleting the release and publishing a security advisory; old Rekor entries remain.

## Activation steps (when the Product Owner approves)
1. Make the repository public and configure the tag ruleset and the `release` environment.
2. Copy `docs/opensource/release.workflow.yml.example` to `.github/workflows/release.yml` via a pull request; re-pin actions.
3. Create the tag; review the pre-release; verify with the command above from a clean machine.
