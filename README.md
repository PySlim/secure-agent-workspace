# secure-agent-workspace

**Let Claude Code work on its own, without giving it your passwords or your machine.**

> **Prerelease (`ws` 0.4.0-rc12). Not audited by a third party, not production-ready.** Read [Known limitations](#known-limitations) and use throwaway databases and test accounts.

Running an AI coding agent without permission prompts is fast, but whatever it runs, and any prompt injection that steers it, then has your shell, your SSH keys, your cloud credentials and your database passwords. `ws` gives each project its own sandbox instead:

- **An isolated, rootless container per project.** Claude Code runs there without permission prompts; your home folder, keys and other projects are not in it.
- **No credentials inside.** Databases and AWS are reached through *secure-executor*, a separate container that holds the credentials. The agent asks it to run an operation, and never sees a password or a key.
- **Writes wait for you.** Reads are answered at once. Writes (a database change, an AWS call, a Terraform apply) are *prepared* by the agent and run only after you approve them from your own terminal, which the agent cannot reach.
- **Egress through an allowlist.** The container reaches the internet only through a proxy that allows the domains you list.
- **Test services and image builds without Docker.** Throwaway databases next to the workspace (`services:` in the project manifest), and container images built on your machine from a commit you review (`ws image build`).

<!-- demo: a short recording of «ws claude» → the agent prepares a write → «ws approve» on the host -->

*Versión en español: [README.es.md](README.es.md).*

## Quick start

**Requirements:** Linux (amd64 or arm64) with **Podman 4 or later** working rootless (a 65536-id range in `/etc/subuid` and `/etc/subgid`; `ws doctor` checks it and says how to fix what is missing). On **Ubuntu that means 24.04 or later**: 22.04 ships Podman 3.4, which does not work. Arch, Manjaro and Fedora ship a recent Podman. On Windows, use WSL2 (below). A macOS build (Intel and Apple silicon, with a `podman machine`) exists but has **not been tested on a real machine yet** ([#23](https://github.com/PySlim/secure-agent-workspace/issues/23)). The images are published for amd64 and arm64, so nothing runs emulated.

**On Windows:** use **WSL2 with Ubuntu 24.04** (`wsl --install -d Ubuntu-24.04`) and follow the Linux steps below inside it, from your Linux home (`cd ~`), not from `/mnt/c`. Tested end to end on Windows Server 2025 (the base of Windows 11 24H2). Installing WSL needs administrator rights: without them, ask your IT team to enable it. On a clean machine the first `wsl --install` may only install WSL itself: after the reboot it asks for, run it again if Ubuntu is not there yet. WSL cannot open a browser for `gh auth login`: open https://github.com/login/device in Windows and type the code it shows. **Native Windows (PowerShell with a `podman machine`) works with Podman 6.2 or later**, on a machine *created* by it: machines created by Podman 6.1 or earlier cannot apply the memory and process limits every workspace gets, updating Podman does not change them, and `ws doctor` says to recreate the machine (`podman machine rm`, `podman machine init`). Tested on Windows Server 2025 with Podman 6.2.1 up to `ws project add` and `ws check`. Reports from other setups (Windows 11 Home, ARM64, Docker Desktop installed…) are welcome in [#9](https://github.com/PySlim/secure-agent-workspace/issues/9).

```
# Ubuntu 24.04: sudo apt install -y podman crun uidmap git curl
curl -fsSL https://github.com/PySlim/secure-agent-workspace/releases/download/v0.4.0-rc12/install.sh | WS_VERSION=0.4.0-rc12 sh
export PATH="$HOME/.local/bin:$PATH"   # if the installer says ~/.local/bin is not in your PATH (Ubuntu adds it at your next login)
ws doctor        # checks Podman, ids, disk…
ws init          # a few questions, then it pulls the public images
ws start         # the executor and the egress proxy
cd ~/src/my-repo && ws manifest init && ws project add --file .claude-ws.yaml
ws claude PROJECT                          # the name «ws project add» printed; Claude Code is installed from npm the first time
ws pending · ws approve ID · ws reject ID  # the agent's writes, from your terminal
```

Claude Code is Anthropic's software and is not shipped in the images: `ws claude` installs it from npm the first time it opens each project, and its use is subject to Anthropic's terms. You log in to Claude Code with your own account.

## Using ws in detail

Install the binary from a GitHub release (it checks the download against the release's `SHA256SUMS`). There are only prereleases so far, which GitHub's `latest` links skip, so name the version:

```
curl -fsSL https://github.com/PySlim/secure-agent-workspace/releases/download/v0.4.0-rc12/install.sh | WS_VERSION=0.4.0-rc12 sh      # Linux, macOS
$env:WS_VERSION='0.4.0-rc12'; irm https://github.com/PySlim/secure-agent-workspace/releases/download/v0.4.0-rc12/install.ps1 | iex   # native Windows: Podman 6.2 or later
```
The container images are public on ghcr.io (`ghcr.io/pyslim/secure-agent-workspace*`) and pinned by digest in each binary: no registry login is needed. Claude Code is not in them: it is Anthropic's software, and `ws claude` installs it from npm (`@anthropic-ai/claude-code`) the first time it opens each project; its use is subject to Anthropic's terms.

Then:

```
ws doctor                                 # checks Podman, ids, disk… and says how to fix what is missing
ws init                                   # asks the configuration and pulls the release images (pinned by digest)
ws start                                  # executor and egress proxy
ws manifest init && ws project add --file .claude-ws.yaml    # one workspace per project (from the repo's clone)
ws claude NAME                            # Claude Code inside the project's workspace
ws pending | ws approve ID | ws reject ID # approve the agent's writes from the host
ws reconcile [ID]                         # a write with an unknown result: the executor checks, you confirm
```
To update later: `ws upgrade` (or `ws upgrade --check` to only look). It downloads the newest release's binary (with `gh` when it is installed and logged in, which also reaches a private repository; plain HTTPS otherwise), checks it against `SHA256SUMS`, replaces itself (keeping the old one as `ws.previous`), then pulls that release's images and recreates the executor and the proxy. Workspaces in use are recreated only if you agree, since that cuts their Claude sessions; your configuration, projects, tokens, connections and `/workspace` are kept. `ws doctor` says when a newer release exists.

Shell completion (commands, options and project names; since 0.4.0-rc12): add the line for your shell to its startup file, after the one that puts `~/.local/bin` in your `PATH`, and open a new terminal.

```
source <(ws completion bash)    # ~/.bashrc
source <(ws completion zsh)     # ~/.zshrc
```

`ws help` lists every command. Full guide: [workspace/README.en.md](workspace/README.en.md) ([Spanish](workspace/README.md)); auditing and troubleshooting: [workspace/TROUBLESHOOTING.md](workspace/TROUBLESHOOTING.md); manifest reference: [examples/claude-ws.example.yaml](examples/claude-ws.example.yaml).

## How it works: secure-executor

The executor is also usable on its own, as a systemd service ([system install](#alternative-system-install-linux--systemd)). Giving an agent an API key or a database password means the agent (and anything that can steer it, like a prompt injection) can do whatever that credential allows. Secure Executor separates:

| Concern | How it is separated |
|---|---|
| **Agent identity** | The agent runs as a dedicated Unix user (`claude-worker` by default) with no sudo, no `wheel`, no `docker`. The daemon identifies callers by kernel peer credentials (`SO_PEERCRED`). |
| **Service credentials** | Stored root-only (`0600`) and handed to the daemon through systemd `LoadCredential`. The agent never sees them. |
| **Read permissions** | A per-identity, per-connection policy decides which read operations the agent may run. Read-only database roles are separate from write roles. |
| **Preparing changes** | The agent can only *prepare* a write; preparing changes nothing. |
| **Administrative approval** | A different, administrative identity reviews and approves on another channel (a separate socket). The agent cannot reach it. |
| **Controlled execution** | Only after approval does the daemon execute the exact prepared operation, with limits, auditing and reconciliation of uncertain outcomes. |

## Architecture

```
 agent (claude-worker) --secure-exec--> [agent socket] --\
                                                          secure-executor (daemon, systemd, dedicated user)
 operator (admin identity) --secure-exec-admin--> [admin socket] --/        |  credentials via LoadCredential
                                                                            +--> Brevo API / PostgreSQL / Oracle
 root --secure-executor-ctl--> install, accounts, connections, policy, backup, rollback, doctor
```
Four executables: `secure-executor` (daemon), `secure-exec` (agent CLI), `secure-exec-admin` (approver CLI), `secure-executor-ctl` (administration).

## Current capabilities

- **Brevo**: read; write operations (templates) prepared by the agent and approved by an operator.
- **PostgreSQL**: bounded reads; structured DML (INSERT/UPDATE/DELETE) and SQL migrations (DDL, in one transaction, statically checked) prepared by the agent and approved by an operator.
- **Oracle**: read-only (verified TLS, wallet or CA).
- **AWS**: reads through roles the executor assumes; writes and `terraform apply` (in a separate runner container) with approval.
- **Mail**: read only, over IMAP, in the folders you choose (Gmail, Zoho or another server; no Microsoft yet).
- Policy per identity and connection; connections are created **disabled**, production connections cannot be written to.
- Audit log, backups, rollback, and a `doctor` diagnostic.

See the [CHANGELOG](CHANGELOG.md) for what each release added.

## Security model (short version)

Read [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md). The essentials:

- Human approval is only a real barrier if **the agent cannot become root**. If you run the agent under a user that has `sudo`, `wheel` or `docker` access (known risk **R1**), a compromised agent can bypass preparation/approval separation. Install with a dedicated agent identity (the installer creates one and refuses to continue if it has privileged groups).
- Requiring an interactive terminal to approve does **not**, by itself, prove that a human is present.
- Nothing here has been independently audited.

## Alternative: system install (Linux + systemd)

### Requirements

Linux x86_64 with systemd ≥ 250, installed as root. The installer recognises **Ubuntu 24.04 LTS** and **Arch/Manjaro**. Only linux/amd64 is built. See [docs/opensource/ARCH-COMPAT.md](docs/opensource/ARCH-COMPAT.md) for what has and has not been tested.

### Install (clean machine)

Release packages are published as GitHub *pre-releases*. Verify before you run anything:

```
sha256sum secure-executor-0.3.0-rc3-linux-amd64.tar.gz       # compare with the hash in the release notes (ideally obtained from a second channel)
sudo install -d -m 700 /root/secex && sudo tar -xzf secure-executor-0.3.0-rc3-linux-amd64.tar.gz -C /root/secex
cd /root/secex/secure-executor-0.3.0-rc3-linux-amd64
sudo ./install.sh --dry-run --expect-sha256 <sha256 of secure-executor-ctl from the release notes> --approver <your-admin-user>
sudo ./install.sh --install --expect-sha256 <same>   --approver <your-admin-user>
sudo ./install.sh --verify
```
The installation is **inactive on purpose**: no accounts, credentials or connectors exist until you add them. Artifacts are **not signed yet** (see [SECURITY.md](SECURITY.md)); the SHA-256 reference is the only provenance check.

### Initial configuration and usage

Run administrative steps as root on a terminal that is *not* the agent's session. Full walkthrough (currently in Spanish): [docs/distribucion/INSTALL-GUIDE.md](docs/distribucion/INSTALL-GUIDE.md). In outline, with a disposable PostgreSQL on localhost:

```
sudo secure-executor-ctl connection propose --alias lab-pg --engine postgresql --project demo --env dev \
     --host 127.0.0.1 --port 5432 --database labdb --read-user lab_reader --write-user lab_writer --tls-mode disable --out lab-pg.json
sudo secure-executor-ctl connection apply --proposal lab-pg.json            # reviews, asks for passwords without echo; the connection is created DISABLED
sudo secure-executor-ctl change propose migrate-v2 --out migrate.json && sudo secure-executor-ctl change apply --proposal migrate.json   # new installs start with policy v1
sudo secure-executor-ctl change propose enable --alias lab-pg --out enable.json && sudo secure-executor-ctl change apply --proposal enable.json
sudo secure-executor-ctl change propose grant --alias lab-pg --identity <agent-identity> --ops test,schemas,tables,columns,query,change --out grant.json
sudo secure-executor-ctl change apply --proposal grant.json --restart

# as the agent identity
secure-exec db query --connection lab-pg --file query.sql
secure-exec db change prepare --connection lab-pg --file change.json         # prepared, NOT executed

# as the administrative identity, in a separate session
secure-exec-admin db-operations list --state pending
secure-exec-admin db-operations approve <operation-id>                        # executes the change
```
(`tls-mode disable` is only accepted for loopback hosts.)

## Known limitations

- **R1**: agent identities with administrative privileges defeat the model (see above).
- Prerelease; no external security audit; artifacts unsigned.
- `ws`: tested on Linux amd64 and on Windows Server 2025 through WSL2 + Ubuntu 24.04 ([#9](https://github.com/PySlim/secure-agent-workspace/issues/9)). Native Windows works with a `podman machine` created by Podman 6.2 or later (tested on Windows Server 2025 with Podman 6.2.1); one created by 6.1 or earlier has no cgroup controllers, so the workspaces' memory and process limits cannot be applied (`ws doctor` fails and says to recreate it). Binaries are unsigned (Windows SmartScreen will warn).
- System install: linux/amd64 only. The clean-install acceptance on a second Linux machine (VM with real systemd) is **still pending**; see [docs/distribucion/VM-VALIDATION.md](docs/distribucion/VM-VALIDATION.md).
- Oracle is read-only. PostgreSQL has no DDL. Brevo writes are limited to templates.
- Most operational documentation and CLI messages are in Spanish; English translations are welcome contributions.
- The Go module path is a placeholder (`example.com/secure-executor`); the project is distributed as release binaries, not as an importable library.

## Building and testing

```
go build -o ~/.local/bin/ws ./cmd/ws && ws build all       # ws and its images from a clone
install/release-ws.sh 0.4.0-rc12 [--push]               # ws release: binaries for 6 OS/arch, images, SHA256SUMS
install/dist.sh 0.3.0-rc3 dist001-out                 # reproducible release package (needs the Go toolchain named in go.mod)
go vet ./... && go test -mod=vendor -count=1 ./...
test/dist001/run-local.sh dist001-out/*.tar.gz        # installer tests on a throwaway root (no privileges, no real systemd)
```
Dependencies are vendored. `test/dist001/lab-systemd.sh` is the acceptance lab for a clean VM.

## Contributing

Pull requests are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md). Questions: [SUPPORT.md](SUPPORT.md).

## Security policy

Do **not** open public issues for vulnerabilities. See [SECURITY.md](SECURITY.md).

## License

Apache License 2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE). Third-party components: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Compliance review: [docs/opensource/LICENSE-AUDIT.md](docs/opensource/LICENSE-AUDIT.md).

This project is independent, not affiliated with or endorsed by Anthropic, Brevo, Oracle or the PostgreSQL project; those names are used only to describe what it connects to.
