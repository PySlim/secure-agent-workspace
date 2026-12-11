#!/bin/sh
# Installs ws, the secure-agent-workspace launcher, on Linux or macOS: downloads the prebuilt binary of a GitHub release,
# checks it against the release's SHA256SUMS and puts it in ~/.local/bin (no Go, no clone, no root).
#
#   curl -fsSL https://github.com/__WS_REPO__/releases/latest/download/install.sh | sh
#
# Variables: WS_VERSION=0.4.0 (default: the latest release) · WS_INSTALL_DIR=DIR (default: ~/.local/bin)
#            WS_RELEASE_URL=URL (where the assets are; default: the release on GitHub)
#
# The checksum guards against a broken or truncated download. It comes from the same release, so it does not
# protect against a release that was itself tampered with.
set -eu

repo="__WS_REPO__"
dir="${WS_INSTALL_DIR:-$HOME/.local/bin}"

fail() { echo "install.sh: $*" >&2; exit 1; }

case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  *) fail "unsupported system $(uname -s): on Windows use install.ps1" ;;
esac
case "$(uname -m)" in
  x86_64 | amd64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) fail "unsupported architecture $(uname -m)" ;;
esac

if [ -n "${WS_RELEASE_URL:-}" ]; then
  base="$WS_RELEASE_URL"
elif [ -n "${WS_VERSION:-}" ]; then
  base="https://github.com/$repo/releases/download/v${WS_VERSION#v}"
else
  base="https://github.com/$repo/releases/latest/download"
fi

if command -v curl >/dev/null 2>&1; then
  fetch() { curl -fsSL --retry 3 -o "$2" "$1"; }
elif command -v wget >/dev/null 2>&1; then
  fetch() { wget -q -O "$2" "$1"; }
else
  fail "curl or wget is needed"
fi
if command -v sha256sum >/dev/null 2>&1; then
  sha256() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then
  sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }
else
  fail "sha256sum or shasum is needed to check the download"
fi

asset="ws-$os-$arch"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

echo "Downloading $asset from $base"
fetch "$base/$asset" "$tmp/ws" || fail "could not download $base/$asset"
fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS" || fail "could not download $base/SHA256SUMS"
want=$(awk -v a="$asset" '$2 == a || $2 == "*" a { print $1; exit }' "$tmp/SHA256SUMS")
[ -n "$want" ] || fail "$asset is not listed in SHA256SUMS"
got=$(sha256 "$tmp/ws")
[ "$got" = "$want" ] || fail "checksum mismatch for $asset (expected $want, got $got): not installed"

mkdir -p "$dir"
chmod 0755 "$tmp/ws"
mv -f "$tmp/ws" "$dir/ws"
echo "✓ $("$dir/ws" version) installed in $dir/ws"

case ":$PATH:" in
  *":$dir:"*) ;;
  *) echo "⚠ $dir is not in your PATH: add it to your shell's profile, e.g.  export PATH=\"$dir:\$PATH\"" ;;
esac
# Same order as the README. Over an existing setup the next step is setting up this version's images instead.
config="${WS_CONFIG:-${XDG_CONFIG_HOME:-$HOME/.config}/claude-ws/config}"
if [ -f "$config" ]; then
  echo "Next: ws upgrade --apply   (downloads this version's images and recreates the executor and the proxy)"
else
  echo "Next: ws doctor   (checks Podman, ids and disk, and says how to fix what is missing)"
  echo "      ws init     (asks a few questions and downloads the images)"
fi
