# Changelog

Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The project is in prerelease. The system install (dist.sh/systemd) is versioned `0.3.0-rcN`; the `ws` launcher starts at `0.4.0-rcN`.

## [Unreleased]
### Added
- **Mail connections, read only** (`engine: mail` in the manifest): the agent lists, searches and reads the messages of the folders you choose in a mailbox, over IMAP, without seeing its password. Gmail and Zoho with an app password, or any IMAP server with `provider: custom`; tested against a real Gmail mailbox, not yet against Zoho. It cannot send, move or delete, reading does not mark messages as read, and attachments are listed, not downloaded. Inside the workspace: `secure-exec mail` and the new `mail` skill. Use a dedicated mailbox ([#35](https://github.com/PySlim/secure-agent-workspace/issues/35)).

## [0.4.0-rc12] — 2027-01-01 (release candidate)
Shell completion for `ws`, an updated PostgreSQL driver, and PostgreSQL passwords with special Unicode characters that now work. Upgrading from rc11: `ws upgrade` (the executor is the image that changes; the others are rebuilt from the same sources; it asks before recreating workspaces in use). Projects' files, the home volume and Claude Code's login are kept.
### Added
- `ws completion bash|zsh` prints a completion script for the commands, their subcommands and options, and the project names. To enable it, add `source <(ws completion bash)` to `~/.bashrc`, or `source <(ws completion zsh)` to `~/.zshrc` ([#7](https://github.com/PySlim/secure-agent-workspace/issues/7)).
- The full `ws` guide is now also in English: [workspace/README.en.md](workspace/README.en.md) ([#6](https://github.com/PySlim/secure-agent-workspace/issues/6)).
### Changed
- PostgreSQL driver: pgx 5.13.0 → **5.14.1**. It fixes four vulnerabilities in features the executor does not use (arguments in the simple protocol, `sslmode=verify-ca` without a root certificate, `CopyFrom`). pgx is no longer tested against PostgreSQL 14 and earlier; the executor still accepts 12 or later ([#41](https://github.com/PySlim/secure-agent-workspace/pull/41)).
### Fixed
- PostgreSQL: passwords with ligatures, full-width characters or zero-width spaces failed with `authentication_failed`, although they work in `psql`. pgx now prepares them as the server does.

## [0.4.0-rc11] — 2026-12-30 (release candidate)
`ws` works on **Ubuntu 26.04**, where the egress proxy stopped at start and the workspaces had no internet, and `ws` now notices when the proxy is down. Upgrading from rc10: `ws upgrade` (the egress image is the one that changes; the others are rebuilt from the same sources; it asks before recreating workspaces in use). If you disabled the host's AppArmor profile for tinyproxy as a workaround, you can enable it again after upgrading: [workspace/TROUBLESHOOTING.md](workspace/TROUBLESHOOTING.md#the-egress-proxy-does-not-stay-up). Projects' files, the home volume and Claude Code's login are kept.
### Fixed
- **The egress proxy stopped at start on hosts with an AppArmor profile for tinyproxy**, and the workspaces had no way out. **Ubuntu 26.04 ships that profile enabled**, so the quick start failed there. The profile attaches to `/usr/bin/tinyproxy`, also inside the rootless container, and does not let it read its configuration. The image now runs it from `/usr/local/libexec/ws-egress-proxy`. Needs the new egress image ([#36](https://github.com/PySlim/secure-agent-workspace/issues/36)).
- `ws start` said «executor and proxy running» when the proxy had stopped. It now waits until the proxy accepts connections; if it stopped, it fails and shows its last log lines. `ws project add`, `ws claude` and the other commands that need the proxy check it too.
- `ws project add` does not try to clone while the proxy is down, and suggests replacing the GitHub token only when GitHub refused the access, not for proxy or DNS errors.
### Added
- `ws doctor` reports an egress proxy that stopped by itself and, while the installed image is affected, a host AppArmor profile for tinyproxy.

## [0.4.0-rc10] — 2026-12-14 (release candidate)
Database connections that are slow to open no longer look like slow statements, and get more time. Upgrading from rc9: `ws upgrade` (the executor is new, and so is the workspace image, which carries the `db` skill; it asks before recreating workspaces in use). Nothing changes inside the workspaces: projects' files, the home volume and Claude Code's login are kept.
### Fixed
- **PostgreSQL: a connection that could not be opened in time was reported as `statement_timeout`.** It is now `connect_timeout`. Nothing had run in the database, but the error read as a slow statement, so an agent would rewrite a migration or seed that was never the problem. Migrations already send the whole script in one round trip, so the number of statements does not matter.
- **PostgreSQL: the connect timeout goes from 5 to 15 seconds.** It covers DNS, TCP, TLS and authentication: 7–8 round trips before anything runs. With an executor far from the database (a laptop and RDS in another region), one TCP retransmission was enough to fail an operation intermittently.
- **Oracle: the same two fixes.** A connection that could not be opened in time was reported as `connection_lost` or `statement_timeout`; it is now `connect_timeout`. Opening the connection now has a limit of its own, 15 seconds: go-ora's `CONNECT TIMEOUT` (5 s before) only bounded the TCP dial, and TLS, TNS negotiation and login used up the statement's time.

## [0.4.0-rc9] — 2026-12-12 (release candidate)
Native images for **Apple silicon and arm64 Linux**: every image is published for linux/amd64 and linux/arm64, now built on Fedora 45. Also the installers' next step, a `ws init` that explains skills, and `ws doctor` measuring the right disk inside WSL. Upgrading from rc8: `ws upgrade` (all four images are new; it asks before recreating workspaces in use).

**After upgrading, inside each workspace:** Python goes from 3.14 to **3.15**, so a virtual environment created before (`.venv`, `uv venv`) points to an interpreter that is gone: recreate it (`uv sync`, or `python -m venv` and reinstall). Node.js stays on **26** (26.12 instead of 26.15); if a project has native modules and they fail to load, run `npm rebuild`. Projects' files, the home volume and Claude Code's login are kept.
### Changed
- **The images are multi-arch: linux/amd64 and linux/arm64.** On Apple silicon Macs and arm64 Linux they no longer run emulated. Their base is now **Fedora 45** instead of Arch Linux, which is published for x86_64 only; the software in them is the same (Node.js 26, Python 3.15, Go 1.27.5, PostgreSQL 18 client, Chromium). The images no longer contain `sudo` (Fedora's base image ships it; it was never usable: no setuid bit, `no-new-privileges`). `ws doctor` no longer warns on arm64. Each release publishes one manifest list per image, and `ws` keeps pinning it by digest: Podman pulls the image of its machine's architecture ([#24](https://github.com/PySlim/secure-agent-workspace/issues/24)).
- `ws build --platform linux/amd64,linux/arm64` builds every image for each platform as a manifest list (what `install/release-ws.sh` now publishes; the architecture that is not the machine's is built through `qemu-user-static`). The executor is cross-compiled, not emulated. A new CI workflow builds the four images natively on an amd64 and an arm64 runner and checks that each runs.
- `install.sh` and `install.ps1` end with the README's order: `ws doctor`, then `ws init`. Installed over an existing setup (a `ws` configuration already exists), they say `ws upgrade --apply` instead, which pulls that version's images and recreates the executor and the proxy; `ws init` would only ask the setup questions again ([#20](https://github.com/PySlim/secure-agent-workspace/issues/20)).
- `ws init` says what a skill is (a folder with a `SKILL.md` that teaches Claude Code a task) before asking for extra skills, and that pressing Enter keeps the suggestion ([#21](https://github.com/PySlim/secure-agent-workspace/issues/21)).
### Fixed
- `ws doctor` inside WSL reported the free space of WSL's virtual disk (about 1 TiB, it grows on demand), so on a small `C:` it said «ok» when the images might not fit. Inside WSL it now reads the free space on `C:`, where WSL's disk lives, and warns when that is under 10 GiB; when `C:` is not mounted it says the figure is WSL's virtual disk ([#19](https://github.com/PySlim/secure-agent-workspace/issues/19)).

## [0.4.0-rc8] — 2026-12-11 (release candidate)
Go 1.27.5 (four standard-library vulnerabilities fixed), a `ws start` that waits for a podman machine that has just started, and `ws doctor` checking Podman's network backend. Upgrading from rc7: `ws upgrade` (new executor and workspace images, built with Go 1.27.5; it asks before recreating workspaces in use). On Windows, run `install.ps1` again to get the fixed installer.

Thanks to **[@SatriaBagusNurhadianto](https://github.com/SatriaBagusNurhadianto)** for the first outside contribution ([#8](https://github.com/PySlim/secure-agent-workspace/pull/8)).
### Security
- Built with **Go 1.27.5**, which fixes four vulnerabilities in the standard library that `govulncheck` finds reachable from our code: GO-2026-7052 (`net/http` HTTP/2), GO-2026-7051 and GO-2026-7049 (`net/http`), GO-2026-7038 (`encoding/json`). Building from source needs Go 1.27.5 or later (Arch's `go` package has it since 2026-12-08).
### Added
- `ws doctor` checks Podman's network backend: it warns when Podman does not use netavark, or uses it without aardvark-dns, because then containers cannot reach the proxy and the executor by name. It says how to fix it (on a podman machine: recreate it). Contributed by [@SatriaBagusNurhadianto](https://github.com/SatriaBagusNurhadianto) ([#8](https://github.com/PySlim/secure-agent-workspace/pull/8), closes [#5](https://github.com/PySlim/secure-agent-workspace/issues/5)).
### Fixed
- `ws start` right after `podman machine start` (macOS, Windows) failed with `podman run: … containers/create: EOF` while Podman's API was not ready yet, and a second `ws start` worked. It now tries again up to 5 times (waiting 1 s, 2 s, 3 s, 4 s) when Podman drops or refuses the connection, reading each container's state again before each try; if it still fails, it says to wait and run `ws start` again, or to restart the podman machine. Other errors fail at once, as before ([#18](https://github.com/PySlim/secure-agent-workspace/issues/18)).
- `install.ps1` left `;;` in the user `PATH` when it already ended in `;`. Empty entries are now dropped before adding the install folder, and the folder is not added again when it is already there with a trailing `\` or different capitalization ([#22](https://github.com/PySlim/secure-agent-workspace/issues/22)).

## [0.4.0-rc7] — 2026-12-07 (release candidate)
Native Windows with Podman 6.2+, AWS calls that are not cut at 10 s, and a guided `ws reconcile` for operations whose result is unknown. Upgrading from rc6: `ws upgrade` (new executor and workspace images; it asks before recreating workspaces in use). On Windows with a `podman machine` created by Podman 6.1 or earlier, `ws doctor` says how to recreate it.

Found testing on **Windows Server 2025** (build 26100, the base of Windows 11 24H2) on a cloud VM with nested virtualization, and in a report from a user on **Windows 11** ([#9](https://github.com/PySlim/secure-agent-workspace/issues/9)). Through **WSL2 + Ubuntu 24.04** the whole quick start works: install, `ws doctor`, `ws init`, `ws start`, `ws project add`, `ws claude` and a pull request prepared by the agent.
### Added
- `ws reconcile [ID]`: settling an operation whose result is unknown (`indeterminate`) is now guided. Without an id it lists them; with one (its first 8 characters are enough) it shows the operation and the **executor checks what happened**: in the database for PostgreSQL, and now in **CloudTrail for AWS** (each operation runs in its own role session, `secex-<id>`, looked up with the connection's read role). A conclusive check is confirmed with `y`. Otherwise it prints how to check by hand and asks what you found, a one-line note and the typed phrase (attested). Before, the operator had to find the operation, check AWS by hand, pass `--applied|--not-applied`, `--evidence` and `--attest` (a first attempt without it failed with HTTP 503) and read raw JSON.
- The agent is told the exact command to give the user for an operation with an unknown result (`ws reconcile 9676e9ac`), in the CLI output and in its `aws` and `db` skills; `ws status` and `ws pending` show how many are waiting.
### Fixed
- `secure-exec-admin db-operations reconcile` asked to confirm a check «in the database» for AWS operations; the server's answers on reconciling are in English.
- `ws doctor` said «cgroups v2: ok» where podman cannot apply memory and process limits, and `ws project add` then failed with `crun: open memory.max … No such file or directory`. It now reads the controllers podman can use and fails if `memory` or `pids` is missing, naming the cgroup manager and how to fix it. This is the case of the rootless `podman machine` on WSL (created by Podman 5.8: cgroupfs, no controllers).
### Changed
- AWS connections have their own time limit per call: **30 s by default, up to 60 s** (`statement_timeout_ms`); it was the 10 s of an SQL statement. One AWS call starts the AWS CLI, assumes the connection's role and makes the call, all through the egress proxy: an `ssm send-command` ended at 10 s with `aws_timeout`, so the write was left indeterminate and had to be reconciled by hand. The limit now bounds assuming the role and the call together. SQL connections keep their 10 s cap. Existing AWS connections without an explicit limit get 30 s when the executor is updated. Needs the new executor image.
- **Native Windows works with Podman 6.2 or later.** A `podman machine` created by Podman 6.2+ runs under WSL's own systemd, which delegates the `cpu`, `io`, `memory` and `pids` controllers to rootless Podman: tested on Windows Server 2025 with Podman 6.2.1 (`ws doctor`, `ws init`, `ws start`, `ws project add`, `ws check`; the workspace gets its 2 GiB and 4096-process limits). Machines created by Podman 6.1 or earlier (5.8 in the first test) keep the old setup without controllers even after updating Podman: `ws doctor` now says to install Podman 6.2+ and recreate the machine, instead of «native Windows is not supported».
- README: Windows means WSL2 + Ubuntu 24.04 (tested on Windows Server 2025 and, by a user, on Windows 11); work from the Linux home, not `/mnt/c`; installing WSL needs administrator rights and, on a clean machine, a second `wsl --install` after the reboot; `gh auth login` in WSL goes through https://github.com/login/device; native Windows needs Podman 6.2+ (see above).

## [0.4.0-rc6] — 2026-12-04 (release candidate)
Fixes found by following the quick start on a clean **Ubuntu 24.04** (Podman 4.9.3). On rc5 there, the first project could not store its GitHub token and the agent could not reach the executor. Upgrading from rc5: `ws upgrade` (it pulls the new images and recreates the executor and the proxy; it asks before recreating workspaces in use).
### Fixed
- The agent could not reach the executor on Podman 4.9 ("no se pudo conectar con el ejecutor"): `podman exec --user` drops the container's `--group-add` groups there, and that group opens the executor's socket. Commands in a workspace (`ws claude`, `ws shell`, `ws check`, clones, connection tests) now run as the container's own user.
- `ws project add` could not store a project's first GitHub token on Podman 4.9 (`deleting secret : : no secret data with ID`): `--replace` is passed only when the secret already exists.
- A new project whose name sorted before an existing one registered the **existing** project's agent identity (the project registry was sorted in place under a pointer to the new project).
- If `ws project add` failed after registering the agent, running it again left the executor without the new identity: the executor now restarts right after the registration.
- Agent CLI: with no connections configured, `secure-exec db|aws connections list` printed `servidor HTTP 404`; it now says there are none.
- `ws pending`, `ws approve` and `ws reject` before any project could write failed with a raw socket error, and `ws status` said `pending approvals: unknown`; they now say that nothing can be pending yet and why.
### Changed
- `ws project add` says that preparing the volumes can take minutes (Podman 4.9 copies the image the first time: 3.5 minutes of silence on the test machine).
- `ws init` proposes a memory limit per workspace of half the memory Podman sees, between 2g and 8g (it was always 8g).
- `ws doctor` says how to install `git` and `gh` on each system.
- `ws start` and `ws status` print one line instead of the full list of project steps when there are no projects.
- README: the `PATH` line after `install.sh`, a Windows note (WSL2 + Ubuntu 24.04, untested; issue #9).
- README: opens with what `ws` gives and a quick start with clear requirements (Podman 4+, Ubuntu 24.04+); the executor's design follows. Capabilities list AWS and PostgreSQL migrations.
- `ws doctor` fails (it only warned) with Podman older than 4, and says Ubuntu 22.04 ships 3.4: found installing on a clean 22.04.
- `install/release-ws.sh` refuses a workspace image that contains Claude Code, and the release notes say how it is installed.

## [0.4.0-rc5] — 2026-12-03 (release candidate, first public release)
First public release, in the repository `PySlim/secure-agent-workspace`. Development continues there.
### Changed
- **Name:** the project is published as `secure-agent-workspace` (the command is still `ws`). It is not affiliated with Anthropic.
- **Claude Code is no longer inside the workspace image.** It is Anthropic's software, for each user to install: `ws claude` installs it from npm (`@anthropic-ai/claude-code`) the first time it opens a project, in that project's home volume, as the agent and through the egress proxy; then it updates itself. `WS_CLAUDE_VERSION=x.y.z` fixes a version (reinstalled when it differs; no self-update). `ws build workspace` no longer takes a Claude Code version.
- Container images are public and named after the repository: `ghcr.io/pyslim/secure-agent-workspace` (workspace), `-egress`, `-executor` and `-runner`, pinned by digest in each binary as before. No `podman login` is needed. `install/release-ws.sh` takes the names from the repository (`WS_RELEASE_IMAGE_PREFIX` overrides it), so a fork publishes packages of its own.
- README: install commands for the real repository, with the version named (GitHub's `latest` links skip prereleases).
### Upgrading from the private rc1–rc4
Their `ws upgrade` looks in the old private repository and will not find this release. Install this one over it, then let it set up its images and containers (configuration, projects, tokens, connections and `/workspace` are kept):
```
curl -fsSL https://github.com/PySlim/secure-agent-workspace/releases/download/v0.4.0-rc5/install.sh | WS_VERSION=0.4.0-rc5 sh
ws upgrade --apply      # then «ws claude» installs Claude Code once per project (your login in the home volume is kept)
```

## [0.4.0-rc4] — 2026-12-03 (release candidate)
Upgrading from rc3: `ws upgrade`. Workspaces in use are recreated only if you agree (it cuts their Claude sessions), so they get the new agent instructions; services are added per project with `ws project add` after declaring them in the manifest.
### Added
- `ws image build [PROJECT] REPO_DIR [--ref REF] [--file F] [--tag NAME[:TAG]] [--offline]`, `ws image push IMAGE DEST` and `ws image ls`: build a container image on the host from a **commit** of a repository in a project's workspace, and publish it with your own registry login, without giving the agent a container runtime or credentials. The context is `git archive` of the commit, run in the workspace and unpacked on the host with limits and confinement (no paths or symbolic links leaving it, no devices). Before building it shows the commit (and whether there are uncommitted changes, which are not built), the whole build file and its base images, and asks `[y/N]`. `ADD` from a URL or git is refused. `RUN` steps run as a subordinate uid, with no secrets or host folders, with internet but without reaching the host's own services (rootless builds cannot use the egress proxy's network; `--offline` builds without network). Images are labelled with their project and source; `push` only publishes those, asks first, explains how to log in to ECR or ghcr.io on an authentication error and prints the `…@sha256:` reference to hand to the agent.
- `examples/playwright-remote/`: run Playwright's browser as a project service in the official Playwright image, with the tests still in the workspace (`PW_TEST_CONNECT_WS_ENDPOINT`, `PW_TEST_CONNECT_EXPOSE_NETWORK=<loopback>`), so screenshot baselines recorded in that image keep matching. Tested with Podman: identical screenshots against the service, 1,129 pixels of difference with the workspace's Chromium. The agent's `CLAUDE.md` tells it never to update baselines with the local Chromium and how to propose the service.
- `services:` in the project manifest: throwaway containers for tests (a database, a cache, a queue, a mock server), like the `services:` of a CI job. `ws project add` shows them (`ws project plan`: `+` new, `~` changed, `-` removed) and asks before running them; ws starts them with the workspace on an internal network of that project only, and the agent reaches them by name (`db:5432`). They get no capabilities beyond those database images need to drop to their own user, no new privileges, memory and process limits, no internet, no host folders and no credentials; a changed entry recreates the service empty. Short image names are Docker Hub images, written in full. `ws project stop` stops them, `ws project rm` removes them, and `ws status` shows them. The workspace gets `WS_SERVICES` and keeps the service names out of the proxy (`NO_PROXY`).
### Changed
- The agent's `CLAUDE.md`: tests run in the workspace; there is no Docker there, and GitHub Actions is not to be used as a substitute (no pushes or re-runs just to test). For a database or similar it proposes a `services:` entry; to build an image it commits the build file and asks the developer for `ws image build` / `ws image push`.

## [0.4.0-rc3] — 2026-12-02 (release candidate)
### Added
- `workspace/TROUBLESHOOTING.md` (and `.es.md`): auditing an installation (`ws doctor`, `ws status`, `ws check`, `podman inspect`), why the agent cannot reach AWS (error codes and fixes) and how to change a connection later.
- `ws cp [PROJECT] HOST_PATH [WS_PATH]` and `ws cp [PROJECT] --from WS_PATH [HOST_DIR]`: copy files between the host and a project's workspace (`podman cp` underneath). A workspace's `/workspace` is a Podman volume, not a host folder, so this is how the agent receives a file it cannot download (such as a GitHub Actions artifact, blocked by the egress proxy). Paths in the workspace must stay under `/workspace`; copying out never overwrites a host file. The agent's `CLAUDE.md` now explains this, so it asks for `ws cp` instead of a host path that does not exist.
- `ws domain add DOMAIN…`, `ws domain rm DOMAIN…` and `ws domain ls`: manage your own egress domains without editing the config by hand. A change recreates only the egress proxy, so open workspaces and Claude sessions keep running (before, `ws recreate` removed them all). Domains are checked first (a URL or a port is refused with what to give instead); `ls` shows the base list, yours and those your projects' manifests ask for and are not allowed yet. The agent's `CLAUDE.md` tells it to ask for `ws domain add` on a 403 from the proxy.
- `ws upgrade [--check] [--yes] [--version V]`: update ws in place. It finds the newest release (prereleases only when the installed version is one), downloads this platform's binary with `gh` (also private repositories) or plain HTTPS, checks it against `SHA256SUMS` and that it reports the expected version, and replaces itself (the old binary stays as `ws.previous`). Then the **new** binary runs `ws upgrade --apply`: it pulls its images, recreates the executor and the proxy, removes stopped workspaces (recreated by `ws claude`) and asks before recreating workspaces in use, since that cuts their Claude sessions. `ws doctor` mentions a newer release. Release binaries now carry their repository (`install/release-ws.sh` sets it and checks it). The first upgrade to this version is still manual: earlier binaries have no `upgrade`.
### Changed
- `ws pull` failing with Podman's «unauthorized» now says how to log in to ghcr.io (private images).
- `ws project add` offers to allow the egress domains its manifest asks for (`[Y/n]`) instead of telling you to edit `WS_EXTRA_DOMAINS` and run `ws recreate`; `ws project plan` lists them. Domains already covered by the base list or by a parent domain are no longer reported as missing, and `*.example.com` in a manifest is treated as `example.com` (the proxy ignored the wildcard form).
### Maintainers
- `install/make-dist-repo.sh` generates the public repository from an allowlist of paths, takes the maintainer's private names from an uncommitted file and runs `tools/secret-scan.sh` on the result; real project names were removed from tests and docs.

## [0.4.0-rc2] — 2026-11-30 (release candidate)
### Changed
- The operator tools speak English: `secure-executor-ctl` (change and connection reviews, prompts, help, doctor, install), `secure-exec-admin` (`ws pending`/`approve`/`reject`) and `ws tf apply`. **Typed confirmations change:** `APLICAR …` → `APPLY …`, `SIN-AISLAMIENTO` → `NO-ISOLATION`, `ELIMINAR-SECRETOS` → `DELETE-SECRETS`, `aprobar <hash12>` → `approve <hash12>`, `conciliar …` → `reconcile …`, `DESTRUIR` → `DESTROY`. Yes/no questions show `[y/N]` and still accept `s`/`sí`. The text output of `connection list` uses English keys (`enabled=`, `engine=`, …); the `--json` output is unchanged. Code comments and the agent-facing CLI (`secure-exec`) are not translated yet.
- `ws project add` asks for the AWS access key id of the executor IAM user the first time a project needs it on a machine, checks its format and saves it in the ws config (`WS_AWS_ACCESS_KEY_ID`); without a terminal it says that the id belongs in this machine's ws settings, not in the manifest.
- `ws project add` no longer stops at a connection that is not added: the workspace and its repositories are still set up, and the connection error is reported at the end with how to retry.
- `ws project plan|add` with the executor stopped says so (`ws start`) instead of Podman's "container state improper".
- A Podman network failure when starting a container (netavark "Could not process rule") comes with what to do: `ws stop`/`ws start`, then a reboot.
- `ws project plan|add OWNER/REPO`: a 404 now says that the repository was not found or is not visible to the gh account, or that the manifest is not merged yet (with `--file` as the way to try it), instead of asking whether gh is installed.
- `ws init`: the closing text separates setting up the machine from creating a project's manifest, and the git identity questions say that their defaults come from `git config --global`.

## [0.4.0-rc1] — ws launcher (release candidate, unreleased)
First release of `ws`, the rootless, containerised way to run Claude Code with secure-executor.
### Added
- `ws` is a single Go binary (`cmd/ws`), built for linux, darwin and windows (amd64, arm64); the bash launcher `workspace/ws` is gone. Commands: `doctor`, `init`, `pull`, `build`, `version`, `start`/`stop`/`restart`/`recreate`/`rm`/`logs`/`status`, `check`, `claude`, `shell`, `project plan|add|list|stop|recreate|rm`, `manifest init|check`, `secret github`, `conn`, `grant`/`revoke`, `pending`/`approve`/`reject`, `tf apply`, `admin`, `ctl`, `help`.
- One workspace per project, each with its own agent uid and its own GitHub token (Podman secret); repos and connections declared in a `.claude-ws.yaml` manifest per repository (`ws manifest init` generates it from the clones' `origin`).
- `ws doctor`: checks Podman, subordinate ids, `podman machine`, disk and the images, with how to fix each problem.
- Release images on ghcr.io pinned by digest in the binary (`ws init`/`ws pull`); `ws build` builds them locally from a clone instead.
- `install/release-ws.sh VERSION [--push]`: binaries for 6 OS/arch, amd64 images, `SHA256SUMS` and release notes; `install/ws/install.sh` (Linux, macOS) and `install/ws/install.ps1` (Windows) install the binary from a release and check its SHA-256.
- AWS (M5): reads through roles assumed by the executor, writes with approval (output returned to the agent, with secret-bearing responses withheld and secret fields redacted), `ws tf apply ID` in a separate runner container.
- Workspace image: headless Chromium (`chromium-ws`, `CHROME_BIN`) for E2E and accessibility tests.
- Reading the GitHub token without echo now works on the Windows console (`SetConsoleMode`, no new dependencies).
### Removed
- The single shared workspace (`ws clone`, `claude`/`shell`/`secret` without a project), the shared token, `host-setup` and the host executor mode.
### Known limitations
- Tested on Linux amd64 only; macOS, Windows and `install.ps1` are untested on real machines. Images are amd64 only. Binaries are unsigned.

## secure-executor daemon and tools since 0.3.0-rc3 (in the 0.4.0-rc1 executor image; no system-install release yet)
### Added
- SECEX-IDENTITY-001 — direct mode: `change propose register-direct --identity U --uid N --accept-no-isolation` / `revoke-direct --identity U` register or remove an **existing** Unix user as an agent (no permissions on registration, agent-socket group only, explicit risk acceptance in the proposal and in the confirmation phrase, backup, audit, rollback). Only `secure-executor-ctl` changes; the policy format and the daemon are unchanged. See `docs/distribucion/MODO-DIRECTO.md`.
- SECEX-AUTOAPPROVE-001 — per-identity, per-connection automatic approval of PostgreSQL writes: new agent operation `pg.change.auto` (`change propose grant … --ops change,auto`). A change prepared by that identity on that connection is executed immediately (same single-use, strict-audit-before-write, write-credential, target-verification, exact `expected_rows` and persisted-state guarantees as a human approval; only the human review is skipped). Requires `pg.change.prepare` in the same grant and a write credential; rejected for production at policy load, at proposal review, at prepare and at execution. Revoking `change` also revokes `auto`. Audit event `db.auto_approve`; records carry `auto_approved`. `db connections list` now shows `escritura=con-aprobación|automática` (JSON field `writes`). A policy containing `pg.change.auto` is rejected by older daemons: revoke it before rolling the daemon back to a version without this feature.
- SECEX-MIGRATE-001 — PostgreSQL migrations: `secure-exec db migration prepare --connection A --file m.sql [--name N]` sends a full SQL script (DDL, DML, `DO $$` blocks) that runs in a single transaction with the write credential (all or nothing). New agent operations `pg.migrate.prepare` / `pg.migrate.auto` (`--ops migrate[,migrate-auto]`), same rules as `change`/`auto` (prepare required, never production, revoking `migrate` revokes `migrate-auto`). A static check rejects transaction control, statements that cannot run in a transaction, server/security objects, role-membership grants, `SET` other than `search_path`/`constraints`, `COPY`, psql meta-commands and invisible/control characters; dynamic SQL inside `DO` blocks is not inspected (the write role is the boundary). Unqualified names resolve in the connection's schemas. The approver sees the full SQL. Indeterminate migrations reconcile by operator attestation. Audit event `db.migration.prepare`; `db connections list` shows `migraciones=…` (JSON `migrations`).
- `db change`: `expected_rows: 0` is accepted when declared explicitly (omitting it is still rejected).
- `change propose grant|revoke` also manages Brevo account operations (`list,get,create,update`) for any agent identity.
### Changed
- `doctor`: a privileged agent registered in direct mode is reported as WARN (stating that approval is not a strong boundary in that mode) instead of FAIL; any other privileged agent is still FAIL. New check D36 for `/etc/secure-executor/direct-agents.json`.
- `agent-access status` labels direct-mode agents.

## [0.3.0-rc3] — unreleased (release candidate)
First public candidate.
### Added
- Reproducible distribution package for linux/amd64 (`install/dist.sh`): four executables, `install.sh` (`--help`, `--dry-run`, `--install`, `--verify`, `--rollback`), `MANIFEST.txt`, `SHA256SUMS`, templates and guides.
- Open-source project files: Apache-2.0 `LICENSE`, `NOTICE`, third-party notices, contribution guide, code of conduct, security policy, issue/PR templates and CI workflows.
### Capabilities (unchanged from the 0.3.0 development line)
- Brevo read and approved writes; PostgreSQL bounded reads and approved structured DML; Oracle read-only; per-identity/per-connection policy; admin tooling (`connection`, `change`, `credentials`, `policy show`, `doctor`, `rollback`).
### Known limitations
- Prerelease, not independently audited, artifacts unsigned; risk R1 documented; clean-VM acceptance pending; Arch Linux external validation pending.
