#!/usr/bin/env bash
# Builds a release of ws (the secure-agent-workspace launcher) on the maintainer's machine; there is no CI.
#
#   install/release-ws.sh VERSION            build and tag the images (dry run: nothing leaves this machine)
#   install/release-ws.sh VERSION --push     also push them to ghcr.io, then build the binaries with their digests
#
# Output (default ./ws-release/VERSION): ws-{linux,darwin,windows}-{amd64,arm64}[.exe], install.sh, install.ps1,
# SHA256SUMS and RELEASE-NOTES.md, ready for «gh release create» (printed at the end, not run).
#
# The images are multi-arch (one manifest list per image, linux/amd64 and linux/arm64; base Fedora): the architecture
# that is not this machine's is built through emulation, so it needs qemu-user-static with its binfmt handlers
# (Arch: pacman -S qemu-user-static qemu-user-static-binfmt · Fedora: dnf install qemu-user-static ·
#  Ubuntu: apt install qemu-user-static). Only the RUN steps are emulated: the executor is cross-compiled.
#
# Requirements: a clean tree (the release is exactly a commit) and, for --push, «podman login ghcr.io» with a token that
# has write:packages.
# Variables: WS_RELEASE_REPO=OWNER/REPO (default: the «origin» remote) · WS_RELEASE_REGISTRY=ghcr.io/owner
#            WS_RELEASE_IMAGE_PREFIX=name (default: the repository's name; images NAME, NAME-egress, -executor, -runner)
#            WS_RELEASE_REUSE_IMAGES=1 (skip the build: reuse the images of an earlier run, e.g. to retry a push)
#            WS_RELEASE_PLATFORMS=linux/amd64,linux/arm64 (default)
set -euo pipefail
cd "$(dirname "$0")/.."

die() { echo "release-ws: $*" >&2; exit 1; }

VER="${1:-}"; shift || true
PUSH=0; OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --push) PUSH=1 ;;
    --out) OUT="${2:?--out DIR}"; shift ;;
    *) die "unknown option $1" ;;
  esac
  shift
done
[[ "$VER" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-(rc|beta|alpha)[0-9]+)?$ ]] || die "usage: install/release-ws.sh VERSION [--push] [--out DIR] (VERSION like 0.4.0 or 0.4.0-rc1)"
OUT="${OUT:-$PWD/ws-release/$VER}"
case "$OUT" in /*) ;; *) OUT="$PWD/$OUT" ;; esac

[ -z "$(git status --porcelain)" ] || die "the tree has uncommitted or untracked changes: a release is exactly one commit"
PLATFORMS="${WS_RELEASE_PLATFORMS:-linux/amd64,linux/arm64}"
[[ "$PLATFORMS" =~ ^linux/(amd64|arm64)(,linux/(amd64|arm64))*$ ]] || die "WS_RELEASE_PLATFORMS: linux/amd64 and/or linux/arm64, separated by commas"
host=$(uname -m)
for p in ${PLATFORMS//,/ }; do
  case "${p#linux/}" in amd64) q=x86_64 ;; arm64) q=aarch64 ;; esac
  [ "$q" = "$host" ] || [ -e "/proc/sys/fs/binfmt_misc/qemu-$q" ] ||
    die "building $p on this $host machine needs emulation: install qemu-user-static with its binfmt handlers (see the top of this script)"
done
COMMIT=$(git rev-parse HEAD)

REPO="${WS_RELEASE_REPO:-}"
if [ -z "$REPO" ]; then
  url=$(git remote get-url origin 2>/dev/null) || die "no «origin» remote: set WS_RELEASE_REPO=OWNER/REPO"
  REPO=$(printf '%s\n' "$url" | sed -E 's#^(git@github\.com:|https://github\.com/|ssh://git@github\.com/)##; s#\.git$##')
fi
[[ "$REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die "could not tell the GitHub repository from «$REPO»: set WS_RELEASE_REPO=OWNER/REPO"
REG="${WS_RELEASE_REGISTRY:-ghcr.io/$(printf '%s' "${REPO%%/*}" | tr '[:upper:]' '[:lower:]')}"
# Image names come from the repository's name (OWNER/secure-agent-workspace → ghcr.io/owner/secure-agent-workspace-egress…), so a
# fork or a renamed repository publishes packages of its own.
PFX="${WS_RELEASE_IMAGE_PREFIX:-$(printf '%s' "${REPO##*/}" | tr '[:upper:]' '[:lower:]')}"
[[ "$PFX" =~ ^[a-z0-9]+([._-][a-z0-9]+)*$ ]] || die "image prefix «$PFX» is not a valid image name: set WS_RELEASE_IMAGE_PREFIX"

TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
export CGO_ENABLED=0
BUILD=(go build -mod=vendor -trimpath -buildvcs=false)

# ── images: built by ws itself, under a name of their own so the developer's local images are not touched
NAME=claude-ws-release   # = ws.ReleaseName
"${BUILD[@]}" -o "$TMP/ws" ./cmd/ws
cat > "$TMP/config" <<EOF
WS_NAME=$NAME
WS_EXECUTOR=container
WS_SKILLS=''
EOF
export WS_CONFIG="$TMP/config"
if [ "${WS_RELEASE_REUSE_IMAGES:-}" = 1 ]; then
  echo "== reusing the images of an earlier run"
else
  "$TMP/ws" build all --src "$PWD" --ref "$COMMIT" --platform "$PLATFORMS"
fi

declare -A LOCAL=([egress]="localhost/$NAME-egress:latest" [executor]="localhost/$NAME-executor:latest"
                  [workspace]="localhost/$NAME:latest" [runner]="localhost/$NAME-runner:latest")
declare -A REMOTE=([egress]="$REG/$PFX-egress" [executor]="$REG/$PFX-executor"
                   [workspace]="$REG/$PFX" [runner]="$REG/$PFX-runner")
ROLES=(egress executor workspace runner)
for r in "${ROLES[@]}"; do
  podman manifest exists "${LOCAL[$r]}" || die "missing the manifest list ${LOCAL[$r]} (run without WS_RELEASE_REUSE_IMAGES)"
  for p in ${PLATFORMS//,/ }; do
    podman manifest inspect "${LOCAL[$r]}" | grep -q "\"architecture\": \"${p#linux/}\"" || die "${LOCAL[$r]} has no $p image"
  done
done
# Claude Code must not be in the published workspace image («ws claude» installs it per project): refuse if it is.
for p in ${PLATFORMS//,/ }; do
  if podman run --rm --platform "$p" --network none --entrypoint sh "${LOCAL[workspace]}" -c 'command -v claude || ls -d /usr/lib/node_modules/@anthropic-ai /usr/local/lib/node_modules/@anthropic-ai 2>/dev/null' | grep -q .; then
    die "the workspace image ($p) contains Claude Code: it is Anthropic's software and is not redistributed in the images"
  fi
done

if [ "$PUSH" != 1 ]; then
  echo
  echo "Dry run: the images are built ($PLATFORMS) as ${LOCAL[workspace]}…; nothing was pushed."
  echo "Publish with: install/release-ws.sh $VER --push"
  exit 0
fi

# ── push: the digest the registry stores is what the binaries pin
podman login --get-login "${REG%%/*}" >/dev/null 2>&1 || die "not logged in to ${REG%%/*}: podman login ${REG%%/*} (token with write:packages)"
REL=""
declare -A DIGEST
for r in "${ROLES[@]}"; do
  echo "== push ${REMOTE[$r]}:$VER ($PLATFORMS)"
  # The digest of the manifest list: on each machine podman pulls the image of its own architecture from it.
  podman manifest push --all --digestfile "$TMP/digest" "${LOCAL[$r]}" "docker://${REMOTE[$r]}:$VER"
  d=$(cat "$TMP/digest")
  [[ "$d" =~ ^sha256:[0-9a-f]{64}$ ]] || die "unexpected digest for $r: $d"
  DIGEST[$r]=$d
  REL="${REL:+$REL,}$r=${REMOTE[$r]}@$d"
done

# ── binaries, with the images pinned by digest
rm -rf "$OUT"; mkdir -p "$OUT"
LDF="-s -w -X main.version=$VER -X example.com/secure-executor/internal/ws.releaseImages=$REL -X example.com/secure-executor/internal/ws.releaseRepo=$REPO"
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  os=${target%/*}; arch=${target#*/}; ext=""; [ "$os" = windows ] && ext=.exe
  GOOS=$os GOARCH=$arch "${BUILD[@]}" -ldflags "$LDF" -o "$OUT/ws-$os-$arch$ext" ./cmd/ws
done
for f in install.sh install.ps1; do
  sed "s#__WS_REPO__#$REPO#g" "install/ws/$f" > "$OUT/$f"
done
chmod 0755 "$OUT/install.sh"
"$OUT/ws-linux-amd64" version | grep -q "ws $VER " || die "the linux binary does not report $VER"
grep -aqF "$REPO" "$OUT/ws-linux-amd64" || die "the linux binary does not know its repository ($REPO): «ws upgrade» would not work"

# hygiene: no path of the build machine (its home, this clone) in what is published; the registry owner is public
for needle in "$HOME" "$PWD"; do
  if LC_ALL=C grep -alF -- "$needle" "$OUT"/ws-* "$OUT"/install.* >/dev/null; then
    die "a path of this machine is embedded in: $(LC_ALL=C grep -alF -- "$needle" "$OUT"/ws-* "$OUT"/install.* | xargs -n1 basename | tr '\n' ' ')"
  fi
done

{
  echo "## ws $VER"
  echo
  echo "Commit: \`$COMMIT\`  "
  echo
  echo "Claude Code is not in the images: \`ws claude\` installs it from npm (\`@anthropic-ai/claude-code\`) the first time it opens each project; its use is subject to Anthropic's terms."
  echo
  echo "Install:"
  echo
  echo '```'
  echo "curl -fsSL https://github.com/$REPO/releases/download/v$VER/install.sh | WS_VERSION=$VER sh      # Linux, macOS"
  echo "\$env:WS_VERSION='$VER'; irm https://github.com/$REPO/releases/download/v$VER/install.ps1 | iex   # Windows"
  echo "ws init"
  echo '```'
  echo
  echo "Images (multi-arch: ${PLATFORMS//,/, }), pinned by digest in the binaries:"
  echo
  for r in "${ROLES[@]}"; do echo "- \`${REMOTE[$r]}@${DIGEST[$r]}\` ($r)"; done
} > "$OUT/RELEASE-NOTES.md"
( cd "$OUT" && sha256sum ws-* install.sh install.ps1 > SHA256SUMS && sha256sum -c --quiet SHA256SUMS )

echo
echo "✓ release $VER in $OUT"
ls -1 "$OUT"
cat <<EOF

To publish (check the notes first):
  gh release create v$VER --repo $REPO --target $COMMIT --title "ws $VER" --notes-file $OUT/RELEASE-NOTES.md \\
     $OUT/ws-* $OUT/install.sh $OUT/install.ps1 $OUT/SHA256SUMS
The first time, make the four packages public on GitHub (Packages → $PFX… → Package settings → visibility),
or «ws pull» will be refused for everyone else.
EOF
