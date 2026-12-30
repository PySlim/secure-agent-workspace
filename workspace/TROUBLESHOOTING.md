# ws: auditing and troubleshooting

[Versión en español](TROUBLESHOOTING.es.md)

How to check that a `ws` installation and its project workspaces are set up correctly, how to find out why the agent
cannot reach AWS (or a database), how to change a connection later and how to allow a website. Nothing here changes anything unless it says so.

In the examples, `PROJECT` is a project name (`ws status` lists them), `ALIAS` a connection alias and `claude-ws` the
default `WS_NAME`; use yours.

## 1. Audit in three commands

Run them on the host, in this order. The first fault you find is the one to fix.

### `ws doctor`: the machine

Checks Podman and its version, rootless mode, subuid/subgid, cgroups v2, the OCI runtime (crun is the tested one; runc
gives a warning), free disk, the architecture, the tools `ws` needs and your `ws` config. Every warning or failure
comes with its fix.

### `ws status`: what is running and what the agent may do

```
CONTAINER  NAME               STATE
executor   claude-ws-executor running
egress     claude-ws-egress   running

PROJECT  AGENT   WORKSPACE          STATE    SERVICES
acme     ...     claude-ws-acme     running  db (running)

connections:
  ALIAS        PROJECT/ENV  ENGINE  ENABLED  AGENTS (profile)  MATERIAL
  acme-aws-qa  acme/qa      aws     yes      ...=read          ok
pending approvals: none
GitHub token (acme): own; expires on ...
```

What to look for:

- `executor` and `egress` must be `running`; a project's workspace runs while you use it (`ws claude PROJECT`).
- Every connection the project needs is listed, with `ENABLED yes`.
- `AGENTS (profile)` shows the agent's identity with `read`, `write`, `write-auto` (plus `+terraform` / `+migrate` when
  granted). `(none)` means the agent may not use that connection at all.
- `MATERIAL` must be `ok`. `PROBLEM: …` means the executor is missing something for that connection (usually its
  secret).
- The GitHub token line warns 14 days before the token expires, and says when GitHub rejects it.

If a project has **no connections at all**, its manifest was never applied: see [section 3](#3-the-agent-cannot-reach-aws).

### `ws check PROJECT`: isolation, seen from inside

Runs inside the project's workspace (start it first with `ws claude PROJECT` or `ws shell PROJECT`). Expected output:

| Section | Correct result |
|---|---|
| identity | the project's own uid (1001, 1002…), never root |
| privileges | `CapEff: 0000000000000000` and `NoNewPrivs: 1` |
| executor | the database connections the agent may use (AWS ones are listed with `secure-exec aws connections list`) |
| github | `token of <your GitHub user>` |
| allowed by the proxy (api.anthropic.com) | an HTTP status code; a 4xx is fine, it means the request got through |
| refused by the proxy (example.com) | `blocked (correct)` |
| direct exit without the proxy | `no route (correct)` |
| external DNS (example.com) | `does not resolve (correct)` |

**`REACHABLE!` anywhere means the isolation is broken**: stop the workspace (`ws project stop PROJECT`) and report it.

## 2. Optional: inspect the workspace from the host

`ws check` looks from inside; this looks at how the container was created:

```sh
podman inspect claude-ws-PROJECT --format \
  'ro={{.HostConfig.ReadonlyRootfs}} caps={{.EffectiveCaps}} secopt={{.HostConfig.SecurityOpt}} nets={{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}'
podman inspect claude-ws-PROJECT --format \
  '{{range .Mounts}}{{.Name}}{{.Source}} -> {{.Destination}} rw={{.RW}}{{"\n"}}{{end}}'
```

Expected:

- `ro=true`, no effective capabilities, `no-new-privileges` in `secopt`, and only the internal network
  (`claude-ws-int`).
- Mounts: the project's home and work volumes (read-write), the executor socket and `secex-bin` (read-only) and any
  skills from `WS_SKILLS` (read-only). Never your host home directory, `~/.aws`, `~/.ssh` or a Podman/Docker socket.

The work volume is why `/workspace/...` does not exist on your machine: it lives in Podman's storage. To hand the agent
a file (say, a CI artifact it cannot download) or take one it wrote, use `ws cp`, not the volume's folder on disk
(rootless Podman maps uids, so files written there directly end up with the wrong owner):

```sh
ws cp PROJECT ~/Downloads/screenshots.zip REPO     # into /workspace/REPO, owned by the agent
ws cp PROJECT --from REPO/report.md                # into the current folder; never overwrites
```

## 3. The agent cannot reach AWS

The chain is:

```
agent → secure-exec → executor → AWS connection (exists, enabled, granted) → IAM key → assume role → account
```

### Step 1: `ws status`

Find the AWS connection of the project (`ENGINE aws`):

| What you see | What is missing | Fix |
|---|---|---|
| No AWS connection for the project | The manifest's connection was never applied | `ws project plan OWNER/REPO` (or `--file .claude-ws.yaml` from a clone): it should list the connection as new. Then `ws project add` with the same arguments. If the plan does not show it, add it to `.claude-ws.yaml` (see the [AWS section of the guide](README.en.md#aws-reads-writes-with-approval-and-terraform) and [examples/claude-ws.example.yaml](../examples/claude-ws.example.yaml)) |
| `ENABLED no` | It was disabled, often automatically because its test failed when it was added | Fix the cause (step 2), then `ws conn enable ALIAS` |
| `AGENTS (none)`, or the agent has no AWS profile | The agent was not granted `call` | Set `agent: read` (or more) in the manifest and run `ws project add` again, or by hand: `ws grant PROJECT ALIAS call` |
| `MATERIAL PROBLEM: …` | The executor lacks the connection's secret | `ws conn rm ALIAS`, then `ws project add` again and type the secret key when asked |

### Step 2: test from inside the workspace

```sh
ws shell PROJECT
secure-exec aws connections list
secure-exec aws call --connection ALIAS sts get-caller-identity
```

A JSON answer with `"Account"` means AWS works. Otherwise the error code names the broken link:

| Code | Meaning | Fix (on the host) |
|---|---|---|
| alias missing from the list, or `not_authorized` | The connection does not exist, is disabled or is not granted to this agent (deliberately indistinguishable) | Step 1 |
| `credential_unavailable` | The executor has no secret key for the connection | `ws conn rm ALIAS`, then `ws project add` again |
| `assume_role_failed` | The executor's IAM user could not assume the connection's role. The message carries AWS's reason: a wrong or deactivated access key, a wrong role ARN, or a role whose trust policy does not allow that user | Check the key in IAM and the role (`examples/aws-iam`); then `ws conn rm ALIAS` and `ws project add` again |
| `aws_unavailable` | The executor could not run the AWS CLI | `ws logs executor`; `ws restart`. After changing networks (Wi-Fi), Podman's DNS may be down: `ws stop`, `ws start`, and reboot if it persists |
| `aws_timeout` | The call took longer than the connection allows (30 s by default, at most 60 s) | Narrow a read (`--max-items`, filters, time windows). A write that timed out is **indeterminate**: check in CloudTrail (session `secex-<operation id>`) before reconciling it |
| `aws_operation_forbidden` | By design: the operation returns secrets, or is a write outside the connection's list | Nothing to fix; writes go through `secure-exec aws change prepare` |

When `ws project add` adds an AWS connection it runs this same `sts get-caller-identity` test: `✓ ALIAS` means it
works; `✗ ALIAS: test failed` disables the connection again and prints the reason.

### Step 3: AWS works, but Claude says it cannot connect

There is **no `aws` CLI configured in the workspace, on purpose**: the agent must use `secure-exec aws …`, as the
built-in `aws` skill explains. If Claude tried `aws` directly, ask it explicitly: *"use the aws skill:
`secure-exec aws connections list`"*.

If it does not know the skill, the workspace is running an image from before the skill was added: update the images
(`ws pull` with a release, `ws build workspace` from a clone) and `ws recreate`. **`ws recreate` also removes the
running project workspaces** (their volumes are kept): close your Claude sessions first.

## 4. Changing a connection later

The manifest (`.claude-ws.yaml`) in the repository is the source of truth: change it by pull request, then apply it.
Always run `ws project plan` first to see what will happen.

### Only the agent's permissions change

For example `agent: read` → `agent: write`, or adding `terraform: approve`. The plan shows it as a permissions change,
and `ws project add` applies it after the usual review. The secret is not asked again.

### The destination changes (another AWS account, region or role)

`ws` never repoints an existing connection by itself. The plan reports:

```
! ALIAS   differs from the executor: …
          not changed automatically; to replace it: ws conn rm ALIAS, then run this again
```

Steps:

1. **In AWS first:** the new account needs its roles (`read_role`, and `write_role` / `deploy_role` if you use them),
   with a trust policy that allows your executor IAM user to assume them (`examples/aws-iam`). Otherwise the test fails
   with `assume_role_failed`.
2. In `.claude-ws.yaml`, change `account_id`, the role ARNs (they must belong to that account, or the manifest does
   not validate) and `region` if needed.
3. `ws project plan …`: you should see the conflict above.
4. `ws conn rm ALIAS` (confirmed in the executor).
5. `ws project add …`: adds the connection again, asks for the secret key and tests it.

The executor IAM user does not change: other accounts are reached through roles. Only the secret key is typed again.

### Prefer a new alias when both accounts are needed

If the new account is another environment (QA and production, for example), add a second connection with its own
alias (`acme-aws-prod`) instead of replacing the first. There is no conflict: `ws project add` only adds the new one.
Production connections never allow writes or Terraform.

## 5. The agent cannot reach a website

The workspaces only reach the internet through the egress proxy, which allows a list of domains (each with its
subdomains). A domain outside it fails with a 403 from the proxy (`curl: (7) CONNECT tunnel failed, response 403`,
or a download that "cannot connect"). `ws logs egress` shows each refused request.

```
ws domain ls                         # base list (for everyone), yours, and those your projects ask for
ws domain add dl.google.com gradle.org
ws domain rm gradle.org
```

`ws domain add|rm` saves the change in your ws config (`WS_EXTRA_DOMAINS`) and recreates **only the egress proxy**:
open workspaces and Claude sessions keep running (a download in progress at that moment may fail; retry it). Give
only the domain name: `api.example.com`, not `https://api.example.com/v1`. The agent cannot do this itself: it is
done on the host.

Domains a project's manifest declares (`allowed_domains`) are offered by `ws project add` (`[Y/n]`); `ws domain ls`
lists those still missing. A domain everyone needs belongs in `images/egress/allowed-domains.txt` (a new egress
image).

### The egress proxy does not stay up

`ws start` fails with `the egress proxy stopped` and shows its last log lines (up to 0.4.0-rc10 it said that everything
was running, and clones failed with `Could not resolve proxy: claude-ws-egress`). `ws status` shows `egress … exited`.

If the log says `Could not open config file "/run/egress/tinyproxy.conf"`, the host has an AppArmor profile for
tinyproxy (`/etc/apparmor.d/tinyproxy`; tinyproxy itself need not be installed), and it also applies inside the
container. `ws doctor` warns about it. Egress images after 0.4.0-rc10 run the proxy from another path, which the profile
does not match: update with `ws upgrade`. To keep an older image, disable the profile, unless the host runs a tinyproxy
of its own:

```
sudo mkdir -p /etc/apparmor.d/disable
sudo ln -s /etc/apparmor.d/tinyproxy /etc/apparmor.d/disable/
sudo apparmor_parser -R /etc/apparmor.d/tinyproxy
ws start
ws status      # egress: running
```

To undo it after updating:

```
sudo rm /etc/apparmor.d/disable/tinyproxy
sudo apparmor_parser -r /etc/apparmor.d/tinyproxy
```

## 6. The agent asks for Docker, or a service does not start

There is no container runtime in a workspace, on purpose: Docker or Podman there would be a way out to the host.
What tests usually want from Docker (a database, a cache, a queue, a mock server) goes in the manifest's
`services:` and runs next to the workspace, reached by name (`db:5432`); `$WS_SERVICES` tells the agent which ones
there are. Images are not built in the workspace either: the agent commits the `Containerfile` and asks you to run
`ws image build PROJECT REPO_DIR` (you review the build file first) and `ws image push IMAGE DEST` (your registry
login). It is told not to use GitHub Actions as a substitute test runner.

```
ws project plan --file .claude-ws.yaml   # shows + new, ~ changed (recreated empty) and - removed services
ws project add --file .claude-ws.yaml    # asks before running them; recreates the workspace if names change
ws status                                # SERVICES column: name (state)
podman logs claude-ws-PROJECT_db         # why a service stopped (bad env, out of memory, …)
```

A service that fails to start is reported and does not stop the workspace. Common causes: a variable the image
requires (`POSTGRES_PASSWORD` for `postgres`), too little `memory:` (default `1g`), or an image the host cannot
pull (a private registry needs `podman login` on the host). Service images are pulled by the host, not through the
egress proxy, and services have no internet access.

### `ws image build` / `ws image push`

- *no Containerfile or Dockerfile at the root of that commit*: pass `--file PATH`, or the agent has not committed it
  (only commits are built; `--ref` picks another one).
- *ADD from a URL or git repository is not allowed*: the builder would fetch it from your machine, outside the
  build's network. Change it to `RUN curl …` / `RUN git clone …`, or `COPY` a committed file.
- A `RUN` step cannot download: builds have internet, not the egress allowlist; check the URL or a proxy that your
  network requires. `--offline` disables the network on purpose.
- *the registry refused the push*: log in on the host with your own credentials (the error prints the command for
  ECR and ghcr.io) and retry. The agent never gets those credentials.

## 7. An operation has an unknown result (`indeterminate`)

A write can end without the executor knowing whether it was applied: a database connection that drops after the
`COMMIT` is sent, or an AWS call that runs out of time (`aws_timeout`). The operation is then **indeterminate**: the
agent cannot retry it or prepare an equal one, and it tells you the command to run. `ws status` and `ws pending`
also show it.

```
ws reconcile             # lists the operations with an unknown result
ws reconcile 9676e9ac    # its first 8 characters are enough
```

`ws reconcile ID` shows what the operation was and asks the executor to check what happened, without changing
anything: in the **database** (PostgreSQL), or in **CloudTrail** for AWS, where every operation has its own role
session (`secex-<operation id>`) and the lookup uses the connection's read role. When the check is conclusive you
confirm it with `y`. CloudTrail can take up to 15 minutes to show a call: right after the operation the check says
when to try again.

When the executor cannot settle it (no permission to read CloudTrail, a Terraform apply, a connection that is gone),
it prints how to check it yourself, asks what you found and a one-line note, and you state it, on your own
responsibility, by typing `reconcile <id> applied|not_applied`. Either way the outcome is recorded in the audit
log. Then tell the agent: if it was not applied, it may prepare the operation again (a new one, approved again).
