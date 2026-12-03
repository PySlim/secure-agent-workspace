# Security policy

## Supported versions
Secure Executor is in **prerelease**. Only the latest `0.3.0-rcN` release candidate receives security fixes. There is no stable release yet and no support commitment or response-time guarantee.

## Reporting a vulnerability (privately)
**Do not open a public issue or pull request for a vulnerability.**

1. Go to the repository's **Security** tab → **Report a vulnerability** (GitHub Private Vulnerability Reporting).
2. If that option is not available, contact the repository owner [@PySlim](https://github.com/PySlim) on GitHub and ask for a private channel *without* including details in public; share the details only once a private channel exists.

Maintainer note: Private Vulnerability Reporting must be enabled in *Settings → Security → Code security → Private vulnerability reporting*. Until it is enabled, report option 1 is not available; see `docs/opensource/GITHUB-PUBLICATION.md`.

### Please include
- Affected version/commit and how it was installed (package or source).
- Distribution and systemd version; whether the agent identity is the dedicated one.
- Impact and a minimal reproduction (a throwaway root/policy is ideal).
- Whether credentials, approval bypass or privilege escalation are involved.
- **Never include real credentials, tokens or customer data.**

### What to expect
Reports are handled by the maintainer on a best-effort basis. We aim to acknowledge reports and to coordinate a fix and advisory before public disclosure (coordinated, responsible disclosure). Please give us reasonable time before disclosing; we will credit reporters who wish it.

## Scope
In scope: the daemon, the three CLIs, the installer (`install.sh`, `secure-executor-ctl`), the packaging and its integrity checks, and the documentation where it would cause insecure setups.
Out of scope: vulnerabilities in third-party services or dependencies themselves (report upstream; tell us if our usage is affected); issues requiring a compromised root/kernel; attacks that require the agent identity to already be privileged (see R1).

## Known security limitations
- **R1**: an agent running under a privileged Unix identity defeats the preparation/approval separation (see `docs/SECURITY-MODEL.md`). Interactive-terminal confirmation does not prove a human is present.
- No third-party security audit.
- **Release artifacts are not signed** yet; integrity relies on SHA-256 references obtained through an independent channel.
- The clean-install acceptance on a second Linux machine is pending.
