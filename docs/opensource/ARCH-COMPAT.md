# Platform compatibility (Arch Linux and Ubuntu)

Only **linux/amd64** is built. Compatibility is stated per distribution and only for what was actually exercised.

| Distribution | Recognised by the installer | What has been exercised | Status |
|---|---|---|---|
| Arch Linux / Manjaro | yes (`ID=arch`, `ID=manjaro` or `ID_LIKE` containing `arch`) | development host (Manjaro): unit/integration tests, installer tests on a throwaway root, earlier runs with real systemd 255 in disposable Manjaro containers | **External validation on a clean Arch Linux machine (VM, real systemd) is PENDING.** Do not read the development-host results as that validation. |
| Ubuntu 24.04 LTS | yes | earlier runs with real systemd 255 in disposable Ubuntu 24.04 containers; CI runs the installer tests on an Ubuntu 24.04 runner (throwaway root, no real systemd) | Clean-VM acceptance pending. |
| Other Ubuntu releases, Debian, Fedora, others | no (`--allow-unsupported-platform` exists, at your own risk) | nothing | Unsupported. |
| arm64, Windows, macOS | no | nothing | Unsupported. |

Requirements: systemd ≥ 250 (`LoadCredential`), `groupadd`, `useradd`, `usermod`, root.

A passing result on one distribution does not establish compatibility with another. Contributions that add and test other platforms are welcome (open an issue first).

## Acceptance procedure for the pending validation
Follow `docs/distribucion/VM-VALIDATION.md` on a clean Arch Linux VM (cloud-init example for Ubuntu in `test/dist001/cloud-init/`; on Arch install PostgreSQL manually and adapt `lab-systemd.sh`'s package step). Record the output of `lab-systemd.sh` (both phases) with the release notes before calling Arch Linux validated.
