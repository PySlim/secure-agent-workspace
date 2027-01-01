# secure-agent-workspace: the full guide to ws

[Versión en español](README.md)

An isolated workspace for Claude Code, **without root**. The agent works without permission prompts inside a container
that has no capabilities, reaches the internet only through a proxy with a domain allowlist, and reaches databases and
services only through **secure-executor**, without knowing any password. You approve its writes from the host, where
the agent has no access.

Nothing is tied to one machine: each developer creates their own configuration with `ws init` (it stays out of the
repository).

## Architecture

```
 developer's host (trusted operator) ── rootless podman, no sudo at any step
 │
 ├─ executor   secure-executor + secure-executor-ctl          its own network → databases / Brevo
 │             credentials and policy in volumes; approval channel ONLY inside it (ws approve)
 │             └─ agent-sock volume: the agent's socket (0660, the agent's group) ────────────┐
 ├─ egress     tinyproxy with a DOMAIN allowlist                internal network + a way out  │
 └─ workspace  one per project: Claude Code*, Go, Node, Python, psql, git, gh                 │
               its own uid with no capabilities (CapEff=CapBnd=0), no-new-privileges,         │
               read-only root, INTERNAL network (no external DNS) → HTTPS_PROXY=egress ;      │
               socket ◄───────────────────────────────────────────────────────────────────────┘
```
\* Claude Code is Anthropic's software and is not in the published image. `ws claude` installs it from npm
(`@anthropic-ai/claude-code`) into the project's home volume the first time, and it then updates itself. To pin a
version and stop the updates, set `WS_CLAUDE_VERSION=2.1.0` in the `ws` configuration. Its use is subject to Anthropic's
terms; this project is not affiliated with Anthropic.

Every container uses `--uidmap 0:1:65536`, so the ids inside them match: the executor recognizes each project's agent by
its uid (1001, 1002…, `SO_PEERCRED`), and nothing depends on a developer's own subuid range.

## Quick start

You need `podman` working without root (on Linux, a range of 65536 ids in `/etc/subuid` and `/etc/subgid`; on macOS and
Windows, a `podman machine`). `ws doctor` checks it and says how to fix what is missing.

On Windows, use WSL2 with Ubuntu 24.04 and follow the Linux steps inside it (tested on Windows Server 2025). Native
Windows with `podman machine` works with Podman 6.2 or later, on a machine created by that version. Machines created by
6.1 or earlier do not apply the memory and process limits and must be recreated (`podman machine rm`,
`podman machine init`; `ws doctor` tells you). See [#9](https://github.com/PySlim/secure-agent-workspace/issues/9).

```
ws init                 # checks the machine, asks for the configuration (~/.config/claude-ws/config)
                        # and downloads the release's images (pinned by digest; also: ws pull)
ws start                # executor and proxy; workspaces are created per project (below)
```

To develop `ws` from a clone: `go build -o ~/.local/bin/ws ./cmd/ws`, and build the images with `ws build` instead of
downloading them (the executor is compiled from the committed code at `WS_SECEX_REF`, never from uncommitted changes).
`ws build` uses the clone given with `--src`, the one in `WS_SECEX_SRC` or the current directory.

## Start a project (one workspace per project)

Each project has its own workspace, agent and GitHub token. Its repositories and connections are declared in
`.claude-ws.yaml`, at the root of its main repository (reference:
[examples/claude-ws.example.yaml](../examples/claude-ws.example.yaml)). From the repository's local clone:

```
ws manifest init [DIR…]                  # 0. writes .claude-ws.yaml from the clones' «origin»
                                         # 1. edit it: connections only if you need databases or AWS
ws manifest check .claude-ws.yaml        # 2. validate it
ws project plan --file .claude-ws.yaml   # 3. optional: what step 4 would do, without changing anything
ws project add --file .claude-ws.yaml    # 4. creates the workspace, asks for the project's GitHub token and clones
ws claude NAME                           # 5. Claude Code in the project's workspace
                                         # 6. merge .claude-ws.yaml through a PR; from then on: ws project add OWNER/REPO
```

`ws help` ends with this same list, and `ws manifest init` prints it when it finishes. To change the token:
`ws secret github NAME`, then `ws project recreate NAME`.

**Services for the tests.** There is no Docker in the workspace (it would be a way into the host). What tests usually ask
Docker for (a database, a cache, a queue, a mock server) is declared under `services:` in the manifest, like the
`services:` of a CI job:

```yaml
services:
  db: {image: postgres:16, env: {POSTGRES_PASSWORD: test}}
  cache: {image: redis:7}
```

`ws project add` shows them and asks before running them. `ws` starts them with the workspace (and stops them with
`ws project stop`) on an internal network that only that project uses. The agent reaches them by name (`db:5432`); they
have no internet, no host folders and no credentials. Their data is disposable: changing a service's entry recreates it
empty. Use test values only, because the manifest is in the repository. `ws status` shows their state.

**Building and publishing images.** Images are not built inside the workspace either. The agent writes and commits the
`Containerfile`/`Dockerfile` and asks you for the build; you run it on the host:

```
ws image build NAME api [--ref COMMIT] [--file deploy/api.Dockerfile] [--tag acme-api:1.4] [--offline]
ws image push localhost/acme-api:1.4 123456789012.dkr.ecr.us-east-1.amazonaws.com/acme-api:1.4
ws image ls
```

- `build` takes the **commit** (`git archive` inside the workspace; uncommitted changes are left out). It shows you the
  commit, the whole build file and its base images, and builds only if you answer `y`. It refuses `ADD` from a URL or git.
- `RUN` steps run as a subuid (not as your user), without secrets or host folders. They have internet access but cannot
  reach the services on your machine. The proxy's domain list does not apply here (a rootless build cannot use a named
  network); `--offline` builds without a network.
- Playwright screenshots recorded in the official container (`toHaveScreenshot`): the browser runs as a service in that
  same image and the tests stay in the workspace. Tested recipe:
  [examples/playwright-remote](../examples/playwright-remote/README.md).
- `push` publishes only images built with `ws image build` and asks for confirmation. It uses **your** registry login
  (`podman login`; for ECR, `aws ecr get-login-password … | podman login …`; the error explains it) and returns the
  `…@sha256:` reference to give to the agent. Deploying still goes through the AWS connections, with approval.

Connections by hand, without a manifest (passwords are asked for without showing them; you review and confirm each
change):
```
ws conn add --alias my-db --engine postgresql --project P --env qa --host H --port 5432 \
            --database D --read-user R --write-user W --tls-mode verify-full
ws grant my-db test,schemas,tables,columns,query          # reads
ws grant my-db change                                     # writes that you approve (ws pending / ws approve)
ws grant my-db change,auto                                # automatic writes (never in production)
ws grant my-db migrate | migrate,migrate-auto             # migrations (DDL)
```

Daily work:
```
ws claude NAME          # Claude Code inside, without permission prompts (the first time it installs it from npm and asks you to log in)
ws check NAME           # identity, privileges, executor, GitHub and network, inside the workspace
ws cp NAME ~/Downloads/x.zip repo       # copy a file into the workspace (to /workspace/repo)
ws cp NAME --from repo/report.md        # copy one from the workspace to the current folder
ws pending | ws approve ID | ws reject ID
ws reconcile [ID]       # operations with an unknown result: the executor checks, you confirm
```

To audit the installation, find out why the agent cannot reach AWS or a database, or change a connection:
[TROUBLESHOOTING.md](TROUBLESHOOTING.md).

## Mail (read only)

The agent lists, searches and reads the messages of the folders you choose in a mailbox, over IMAP and without seeing its
password. It cannot send, move or delete; reading does not mark messages as read, and attachments are listed, not
downloaded.

```yaml
# .claude-ws.yaml → connections
acme-support: {engine: mail, provider: gmail, env: qa, user: support@example.com, folders: [INBOX], agent: read}
```

- **Use a dedicated mailbox, never a personal one:** whoever reads a mailbox also reads its verification codes and
  password reset links. And anyone can send it text written to mislead the agent.
- **Gmail:** turn on 2-step verification and create an app password (Google Account → Security). Folders are named after
  the labels; the system ones are `[Gmail]/…` in the account's language.
- **Zoho:** turn on IMAP in the mailbox settings and, with 2-step verification, create an app password. The default server
  is `imap.zoho.com`; paid plans and other regions have their own: write it in `imap:`.
  Not yet tested against a real Zoho mailbox.
- **Any other server:** `provider: custom` with `imap: HOST` (TLS, port 993 unless you give another).
- **Microsoft** (Outlook, Microsoft 365) not yet: it does not accept passwords over IMAP.
- `ws project add` asks for the password in the executor and tests the connection. Inside: `secure-exec mail --help`.

## AWS (reads, writes with approval, and Terraform)

The agent uses AWS without any keys. The executor holds the access key of an IAM user that can only assume roles
([examples/aws-iam](../examples/aws-iam), applied by an administrator), and assumes the connection's role for each call.

```
# 1. IAM (with YOUR administrator credentials, never from the agent)
cd examples/aws-iam && tofu init && tofu apply -var 'projects={acme={envs=["qa"], terraform_envs=["qa"]}}' -var state_bucket=acme-tf-state
# 2. «ws project add» asks for the key's id (AKIA…) the first time on each machine and saves it in
#    ~/.config/claude-ws/config (WS_AWS_ACCESS_KEY_ID; never in the manifest); the secret key is typed into the executor
# 3. in the repository's .claude-ws.yaml:
#    acme-aws-qa: {engine: aws, env: qa, account_id: "123456789012", region: us-east-1,
#                  read_role: arn:aws:iam::123456789012:role/ws-acme-qa-read,
#                  deploy_role: arn:aws:iam::123456789012:role/ws-acme-qa-deploy, terraform: approve, agent: read}
ws project add OWNER/REPO
```

- **Inside the workspace:** `secure-exec aws call --connection acme-aws-qa logs filter-log-events …` for reads;
  `secure-exec aws change prepare …` for the writes on the allowed list, which you approve with `ws approve`;
  `secure-exec aws tf prepare --dir infra --name X` for Terraform.
- **On your machine:** `ws tf apply ID` runs the plan in a throwaway container with the read role and shows it to you. If
  you type the phrase, it applies that plan in another new container with the deploy role. The image (`runner`) comes
  with the release; from a clone, build it with `ws build runner`.

## Configuration (`ws init`)

| Variable | What it is | Default |
|---|---|---|
| `WS_NAME` | prefix of the containers, volumes and networks | `claude-ws` |
| `WS_EXECUTOR` | `container` or `none` (no executor; the `host` mode was retired) | `container` |
| `WS_SECEX_SRC` / `WS_SECEX_REF` | only for `ws build`: secure-executor clone (path or URL) and git reference | — / `HEAD` |
| `WS_SKILLS` | skills from `~/.claude/skills` to mount (read-only) | those with a `SKILL.md` |
| `WS_GIT_NAME` / `WS_GIT_EMAIL` | author of the commits made inside | `git config --global` |
| `WS_MEMORY` / `WS_PIDS` | limits of each workspace | `8g`, or half the machine's memory if that is less (at least `2g`) / `4096` |
| `WS_EXTRA_DOMAINS` | domains (and their subdomains) added to the allowed ones; managed with `ws domain add\|rm` | — |

After editing it by hand, run `ws recreate` (it keeps the volumes); `ws domain` does not need it. To use another
environment: `WS_CONFIG=/path/config ws …`.

## Security model

- **The agent** (workspace) has no capabilities and no way to gain them. It cannot see credentials, configuration or the
  approval channel, and it can only reach the allowed domains. There is no external DNS, so data cannot leak through DNS
  queries.
- **The executor** holds the credentials and applies the policy (bounded reads, structured writes, `expected_rows`,
  production never writable, auditing). Its daemon runs without capabilities.
- **The operator** is the developer's account on the host: it administers and approves with `ws`. The credentials are
  within its reach (in its Podman volumes), never within the agent's.
- What it does **not** cover: a kernel or Podman flaw (an escape lands on an unprivileged subordinate uid). Tokens placed
  inside the workspace (the Claude Code session, `GH_TOKEN`) are within the agent's reach.
- **Do not run Claude Code on the host** with the same account: there is no isolation there.

## Operation

- Domains: `ws domain add|rm|ls` (your own; it recreates only the proxy, and open sessions keep running) or
  `images/egress/allowed-domains.txt` (for everyone; needs a new image). See
  [TROUBLESHOOTING.md](TROUBLESHOOTING.md#5-the-agent-cannot-reach-a-website).
- Logs: `ws logs executor|egress|PROJECT`.
- Advanced administration: `ws ctl …` (secure-executor-ctl on the container's root) and `ws admin …`.
- Shell completion (commands, options and project names; since 0.4.0-rc12): add
  `source <(ws completion bash)` to `~/.bashrc`, or `source <(ws completion zsh)` to `~/.zshrc`, after the line that
  puts `~/.local/bin` in your `PATH`, and open a new terminal.
- Updating to a published release: `ws upgrade` (`--check` only looks for a new one). It downloads the newest release's
  binary (with `gh` if it is installed and logged in, which also reaches a private repository; over HTTPS otherwise),
  checks its SHA-256, replaces itself (the previous one stays as `ws.previous`), downloads that release's images and
  recreates the executor and the proxy. Workspaces in use are recreated only if you agree, because it cuts their Claude
  sessions; stopped ones are removed and `ws claude` creates them again with the new image. Your configuration, projects,
  tokens, connections and `/workspace` are kept. `ws doctor` says when there is a new release.
  From a clone: `git pull`, reinstall `ws` with `go build`, then `ws build all && ws recreate`.

## Uninstall

This deletes the projects' `/workspace` and the stored credentials: push or copy out what you want to keep first.

```
ws project rm NAME --volumes            # each project: workspace, agent and volumes
podman secret rm <WS_NAME>-NAME-github
ws rm
podman volume rm <WS_NAME>-secex-root <WS_NAME>-secex-state <WS_NAME>-agent-sock <WS_NAME>-secex-bin
podman network rm <WS_NAME>-int <WS_NAME>-ext
podman rmi localhost/<WS_NAME> localhost/<WS_NAME>-executor localhost/<WS_NAME>-egress localhost/<WS_NAME>-runner
podman images --format '{{.Repository}}@{{.Digest}}' | grep '^ghcr.io/pyslim/secure-agent-workspace' | xargs -r podman rmi   # the ones from ws pull
```
