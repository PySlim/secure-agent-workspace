# Security model

Status: prerelease, **no external audit**. This document states what the design intends and what has actually been demonstrated; it does not promise more.

## Trust boundaries
| Actor | Identity | Can | Cannot |
|---|---|---|---|
| Agent | dedicated Unix user (default `claude-worker`), member only of the agent group | call the agent socket: reads and *prepare* writes allowed by policy | read credentials or `/etc/secure-executor`, reach the admin socket, approve, change policy |
| Daemon | service user, systemd-hardened unit | hold credentials (via `LoadCredential`), execute approved operations | be started with agent privileges |
| Approver | administrative identity (declared at install with `--approver`) | review and approve/reject/reconcile on the admin socket | — |
| Root administrator | root, from a terminal that is not the agent's | install, accounts, connections, policy, backups, rollback | — |

The daemon authenticates callers with kernel peer credentials (`SO_PEERCRED`) and separates the two sockets by permissions.

## Controls
- Credentials: root-only files (`0600`, directories `0700`), delivered to the daemon by systemd `LoadCredential`; the catalog stores *names*, never values; secrets are redacted in logs and audit.
- Policy: per identity and per connection, least privilege; connections are created disabled; production connections are never writable; writes are structured (no free-form SQL, no DDL).
- Prepared writes: an operation records its exact content and hash; approval executes exactly that; uncertain outcomes become `indeterminate` and require reconciliation.
- Administration: proposals are canonical with a SHA-256; applying needs root, a real terminal and a confirmation phrase containing the hash; audit is fail-closed.
- Installer: dedicated identities, refuses agents in privileged groups (`wheel`, `sudo`, `docker`, …), atomic writes, backups, rollback, refuses to overwrite an existing installation.

## Known risk R1 — privileged agent identity
If the agent runs under a Unix user that can become root (membership of `sudo`/`wheel`, access to the Docker socket, passwordless sudo, …), then **the separation between preparing and approving is not an effective barrier**: such an agent can edit credentials or policy, impersonate the approver or read the daemon's memory.

- On a new installation use the dedicated agent identity the installer creates. Do not give it sudo, do not add it to `wheel` or `docker`, do not let it write policy or credentials, and approve only from a separate administrative identity.
- Do **not** treat "an interactive terminal was used" or "a confirmation phrase was typed" as proof that a human was present: a process with root can open a pseudo-terminal and type the phrase. These controls reduce accidents; they do not authenticate a human.
- `secure-executor-ctl doctor`, `install.sh --verify` and `secure-executor-ctl worker check` report these conditions; they are diagnostics, not guarantees.

### Direct mode (SECEX-IDENTITY-001) — R1 accepted explicitly
An administrator may register an **existing** Unix user (e.g. the operator's own account) as an agent so that the agent runs in that user's session (`change propose register-direct … --accept-no-isolation`, applied with a phrase ending in `NO-ISOLATION`). This is R1 by construction when that user can escalate: approval, audit and the policy still prevent *accidental* writes and keep a trail, but they are **not** a security boundary against a compromised agent in this mode.
- The isolated mode (`claude-worker`) stays the default and is unchanged; the installer still refuses privileged dedicated identities.
- A direct identity is created with **no permissions**; each one is granted afterwards with `change propose grant`. It never receives `operations.approve`, cannot be root, the service user, an approver, the dedicated identity, or a member of the admin group.
- The service policy format is unchanged; the record of direct identities (`/etc/secure-executor/direct-agents.json`, root `0600`) is read only by `secure-executor-ctl`. `doctor` reports a privileged direct agent as **WARN** (never OK); any other privileged agent remains **FAIL**.
- Revocation (`change propose revoke-direct`) removes the identity, all its grants and its agent-socket group membership; it refuses while that identity has live operations.

## Mail connections (read only)
- **Credential:** the mailbox's password, normally an app password. It lives in the executor like a database password. An
  app password gives full access to the mailbox: that this connector only reads is enforced by the executor, not by the
  provider. Use a dedicated mailbox; revoke the app password to cut access.
- **Scope:** the agent names a connection and one of its folders; the server, the mailbox and the folder list are fixed.
  Folders are opened with `EXAMINE` and content is requested with `BODY.PEEK`, so reading does not change the mailbox.
  There is no command to send, move, delete or download attachments. TLS is always verified.
- **Message content is untrusted.** Anyone can write to a mailbox, including text aimed at the agent. Every answer with
  content says so, the CLI prefixes each body line with `| `, invisible and bidirectional characters are removed, and
  text that HTML hides in the usual ways is dropped. This lowers the risk of prompt injection; it does **not** remove it.
  What limits the damage is what the agent can do afterwards: approvals for writes and the egress allowlist.
- **Hostile messages and servers:** each operation has one deadline, at most 8 MiB received and at most 200 nested lists
  (the IMAP library has no such limits). A server the operator chose that is itself malicious could still make the
  executor use a lot of memory.
- **Audit:** operation, folder, counts, duration and the SHA-256 of the request; never addresses, subjects or bodies. At
  most 60 reads per minute and 2 at a time per connection.
- **Not covered:** the folders may hold password resets and verification codes for other services. Whoever can read them
  can take over those accounts, which is why the mailbox must not be a personal one.

## AWS connections (milestone M5)
- **Credential:** the access key of a dedicated IAM user whose only permission is `sts:AssumeRole` on the workspace roles
  (`examples/aws-iam`). It lives in the executor like a database password. Every call assumes the connection's role with
  a short session named `secex-…`, which CloudTrail ties back to the executor's audit log.
- **Tier 1** (`aws.call`, `aws.change.prepare`): the daemon runs the AWS CLI without a shell, without system configuration
  or credential files, and without instance metadata. Global options and `file://` / `fileb://` values are rejected
  (AWS CLI v2 does not fetch `http(s)://` parameter values, so URLs such as an SQS queue URL are allowed), and so are reads that return secrets or tokens. Writes are limited to the connection's list and go
  through the usual prepare → approve → execute flow. The approved destination (account, region, role) is checked
  again before execution.
- **Tier 2** (`aws.tf.prepare`): the agent only submits Terraform code. The operator's `ws tf apply` verifies the
  operation hash, then:
  - asks the executor for a **read-role** session and runs `tofu plan` in a throwaway container: no capabilities,
    read-only root, an unprivileged subordinate uid, and only the providers mirrored in the image (`hashicorp/aws`,
    `hashicorp/random`);
  - shows the full plan. Destroying or replacing a resource needs its own confirmation phrase;
  - approves (single use), receives a **deploy-role** session and applies exactly that plan in a new container;
  - records the result. A failure after resources started changing is `indeterminate` and must be reconciled.

  Before planning, the code is checked: it must use an S3 backend, and provisioners, `data "external"`, remote
  modules, other providers, `.tf.json` and `.tofu` files are rejected.
- **Not covered:**
  - The IAM policies of the roles are the real limit: a read role still sees what `ReadOnlyAccess` shows, minus the
    explicit denies.
  - Terraform runs code the agent wrote inside the throwaway container. That container has general egress, and
    holds the session of its phase (up to one hour with the deploy role).
  - Production has no write or deploy role.

## What has been tested
Unit and integration tests in this repository; the installer on a throwaway root; earlier runs with real systemd 255 in disposable containers (Ubuntu 24.04 and Manjaro) with disposable PostgreSQL/Oracle. The acceptance run on a clean second machine (VM, real systemd) is **pending**. No third-party penetration test or code audit exists.

## Out of scope
Protection against a compromised root or kernel; a malicious database or Brevo account; side channels; denial of service by a legitimate agent beyond the configured limits.
