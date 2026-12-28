#!/bin/sh
# Install agentgate, agentgate-signer and agentgate-mcp from a GitHub release.
#
#   curl -sL https://raw.githubusercontent.com/Armanoide/agentgate/main/install.sh | sh
#   curl -sL https://raw.githubusercontent.com/Armanoide/agentgate/main/install.sh | sh -s -- --version v0.1.0-alpha.10
#   ./install.sh --version v0.1.0-alpha.10
#
# Installs into $PREFIX/bin (default: /usr/local when root, else ~/.local).
# --version or AGENTGATE_VERSION selects the release tag; default is the latest
# GitHub release. Supports linux/darwin on x86_64/aarch64; verifies SHA256SUMS.
set -eu

usage() {
  echo "usage: install.sh [--version <tag>]" >&2
}

version="${AGENTGATE_VERSION:-}"
while [ $# -gt 0 ]; do
  case "$1" in
    --version)
      [ $# -ge 2 ] || { usage; exit 2; }
      version="$2"
      shift 2
      ;;
    --version=*)
      version="${1#--version=}"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2
      usage
      exit 2
      ;;
  esac
done

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fetch() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$1" -o "$2"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$2" "$1"
  else
    echo "need curl or wget" >&2
    exit 1
  fi
}

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    echo "need sha256sum or shasum" >&2
    exit 1
  fi
}

api="https://api.github.com/repos/Armanoide/agentgate"
if [ -z "$version" ]; then
  fetch "$api/releases/latest" "$tmp/release.json" || fetch "$api/releases?per_page=1" "$tmp/release.json"
  version="$(sed -n 's/^ *"tag_name": *"\([^"]*\)".*/\1/p' "$tmp/release.json" | head -1)"
fi
if [ -z "$version" ]; then
  echo "no release tag found" >&2
  exit 1
fi
case "$version" in v*) ;; *) version="v$version" ;; esac

os="$(uname -s)"
arch="$(uname -m)"
case "$os" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  *) echo "unsupported OS: $os" >&2; exit 1 ;;
esac
case "$arch" in
  x86_64|amd64) arch=x86_64 ;;
  aarch64|arm64) arch=aarch64 ;;
  *) echo "unsupported architecture: $arch" >&2; exit 1 ;;
esac
case "$os" in
  linux) target="${arch}-unknown-linux-gnu" ;;
  darwin) target="${arch}-apple-darwin" ;;
esac

if [ -z "${PREFIX:-}" ]; then
  if [ "$(id -u)" -eq 0 ]; then
    PREFIX=/usr/local
  else
    PREFIX="$HOME/.local"
  fi
fi
bin="$PREFIX/bin"
if [ -e "$bin" ] && [ ! -w "$bin" ]; then
  echo "$bin is not writable — set PREFIX or run as root" >&2
  exit 1
fi
mkdir -p "$bin"

asset="agentgate-${version}-${target}.tar.gz"
base="https://github.com/Armanoide/agentgate/releases/download/${version}"
fetch "$base/$asset" "$tmp/$asset"
fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS"
expected="$(awk -v f="$asset" '$2 == f { print $1; exit }' "$tmp/SHA256SUMS")"
if [ -z "$expected" ]; then
  echo "SHA256SUMS has no entry for $asset" >&2
  exit 1
fi
actual="$(sha256 "$tmp/$asset")"
if [ "$actual" != "$expected" ]; then
  echo "checksum mismatch for $asset" >&2
  exit 1
fi

mkdir "$tmp/unpack"
tar -xzf "$tmp/$asset" -C "$tmp/unpack"
for name in agentgate agentgate-signer agentgate-mcp; do
  install -m 0755 "$tmp/unpack/$name" "$bin/$name"
done

echo "installed agentgate, agentgate-signer, agentgate-mcp into $bin"
case ":${PATH:-}:" in
  *":$bin:"*) ;;
  *) echo "add $bin to PATH: export PATH=\"$bin:\$PATH\"" ;;
esac
