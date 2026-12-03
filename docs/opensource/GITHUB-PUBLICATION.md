# Publishing to GitHub — exact procedure (NOT executed)

Every step below needs the Product Owner's explicit go-ahead. Nothing has been pushed, created or enabled. Replace nothing in the commands except where marked.

## 0. Preconditions
1. `docs/opensource/LICENSE-AUDIT.md` item L1 (author attestation) resolved; decide on L2/L5.
2. The clean second-machine validation (`docs/distribucion/VM-VALIDATION.md`, including Arch Linux) executed and its output archived, or the release notes say plainly that it is pending.
3. Release signing decided (section 6), or the release notes say plainly that artifacts are unsigned.
4. On the local publication repository: `git status` clean, branch `main`, `tools/secret-scan.sh` → `SECRET_SCAN_OK`, `go vet`, `go test`, `test/dist001/run-local.sh` green, two builds identical.

## 0b. Generate the publication repository
The development repository (private, with its full history: authors' e-mail addresses and early commits) is **never** made
public. The public repository is a separate one with a single commit, generated from a commit of `main`:
```
DIST_VERSION=0.4.0-rcN install/make-dist-repo.sh /path/to/secex-public
```
It exports an allowlist of top-level paths, refuses private references (generic patterns plus the maintainer's own list
in `~/.config/secure-executor/private-patterns`, one regex per line, never committed) and finishes with
`tools/secret-scan.sh` on the new repository. The development repository (`PySlim/secure-executor`) stays private; the public one is
`PySlim/secure-agent-workspace`, and development continues there after the first publication.

## 1. Create the repository (private first)
```
gh auth status                                  # confirm the PySlim account
gh repo create PySlim/secure-agent-workspace --private --description "Run external-service actions for AI agents without exposing their credentials" --disable-wiki
```
Do **not** use `--source`/`--push`, so nothing is uploaded yet.

## 2. Settings before any code is public
- Settings → General: disable Wikis; keep Issues; enable Discussions only if you will moderate them.
- Settings → Code security: enable **Private vulnerability reporting**, Dependency graph, Dependabot alerts and security updates, **Secret scanning** and **Push protection**. Verify availability with a throwaway report: the *Security* tab must show "Report a vulnerability".
- Settings → Actions → General: "Allow actions created by GitHub and verified creators" at most; Workflow permissions: **Read repository contents** (the workflows also declare minimal `permissions`); do **not** require approval to be disabled for fork PRs: keep "Require approval for first-time contributors" (or stricter). Workflows use `pull_request`, never `pull_request_target`.

## 3. Push only `main`
```
cd <local publication repository>
git remote add origin git@github.com:PySlim/secure-agent-workspace.git
git remote -v && git log --oneline --decorate        # must show exactly the sanitized single-commit history
git push -u origin main                              # only this ref: never --all, --mirror or --tags of the development repo
```

## 4. Protect `main` (repository ruleset or classic branch protection)
```
gh api -X POST repos/PySlim/secure-agent-workspace/rulesets --input - <<'JSON'
{"name":"main","target":"branch","enforcement":"active",
 "conditions":{"ref_name":{"include":["refs/heads/main"],"exclude":[]}},
 "rules":[{"type":"deletion"},{"type":"non_fast_forward"},
  {"type":"pull_request","parameters":{"required_approving_review_count":1,"dismiss_stale_reviews_on_push":true,"require_code_owner_review":true,"require_last_push_approval":false,"required_review_thread_resolution":true}},
  {"type":"required_status_checks","parameters":{"strict_required_status_checks_policy":true,
    "required_status_checks":[{"context":"gofmt, vet, test"},{"context":"go test -race"},{"context":"package, installer tests, reproducibility"},{"context":"secret scan"},{"context":"govulncheck"}]}}]}
JSON
```
Notes: while the maintainer is the only reviewer, GitHub does not let an author approve their own PR; either add a second reviewer or keep the approval requirement at 0 and rely on required checks plus `CODEOWNERS` until a co-maintainer exists, and add a bypass only for the repository admin if truly needed. Check the exact check names after the first workflow run (Actions tab) and adjust the `context` values. Verify the ruleset by trying a direct push to `main` (must be rejected).

## 5. Tag and release (pre-release)
```
git tag -a v0.3.0-rc3 -m "Secure Executor 0.3.0-rc3 (prerelease)"      # on the main commit
git push origin v0.3.0-rc3
gh release create v0.3.0-rc3 --prerelease --title "0.3.0-rc3 (prerelease)" --notes-file RELEASE-NOTES.md \
   secure-executor-0.3.0-rc3-linux-amd64.tar.gz secure-executor-0.3.0-rc3-linux-amd64.tar.gz.sha256 REFERENCE.txt
```
`RELEASE-NOTES.md` must state: prerelease; not independently audited; **artifacts unsigned** (unless section 6 was done); R1; clean-VM and Arch Linux validation status; the SHA-256 of the tarball and of `secure-executor-ctl`. The package must be the one built from the tagged commit (`install/dist.sh 0.3.0-rc3 out`, byte-identical to the archived one). Publish the tarball hash in a second place (e.g., the repository README or an announcement) so users have an independent reference.
After publishing, verify from a clean directory: download the assets with `curl`, run `sha256sum -c`, run `install.sh --dry-run`.

## 6. Signing proposal (nothing created)
Two complementary options; neither requires storing a long-lived private key in the repository or in CI:
1. **GitHub artifact attestations (Sigstore, keyless)**: add a manually triggered release workflow that builds the package from the tag with `install/dist.sh` and calls `actions/attest-build-provenance` (pinned to a commit SHA; permissions `id-token: write`, `attestations: write`, `contents: write` only in that workflow). Consumers verify with `gh attestation verify <tarball> --repo PySlim/secure-agent-workspace`. Needs a public repository (or a plan that supports it).
2. **Detached signature by the maintainer**: `ssh-keygen -Y sign -n file -f <maintainer key> secure-executor-0.3.0-rc3-linux-amd64.tar.gz` (or minisign), publishing the public key in the README and, ideally, in a second channel. The private key stays offline with the maintainer.
Until one is in place, say "unsigned" in release notes and `SECURITY.md` (already stated).

## 7. Make it public (last step)
Only after steps 1–5 are verified privately: Settings → General → Danger zone → Change visibility → Public. Re-check that the security tab, rulesets, Actions permissions and secret scanning are active. Open a "good first issue" list only for in-scope work.

## 8. Rollback of a mistaken publication
Make the repository private again immediately, delete the release and tag, and — if a secret was exposed — **rotate it first** (deleting is not enough: GitHub caches and forks persist). Contact GitHub Support to purge cached views if needed.
