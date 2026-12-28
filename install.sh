#!/bin/sh
set -eu

REPO="michael-berardi/click"
PREFIX="${PREFIX:-$HOME/.local}"
BINDIR="$PREFIX/bin"
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"

case "$OS" in
  darwin) OS="macos" ;;
  linux) ;;
  *) echo "click install: unsupported OS $OS (use install.ps1 on Windows)" >&2; exit 1 ;;
esac

case "$ARCH" in
  arm64|aarch64) ARCH="arm64" ;;
  x86_64|amd64) ARCH="x86_64" ;;
  *) echo "click install: unsupported architecture $ARCH" >&2; exit 1 ;;
esac

ASSET="click-${OS}-${ARCH}"
TAG="${CLICK_VERSION:-$(curl -q -fsSL --proto '=https' --tlsv1.2 -- "https://api.github.com/repos/$REPO/releases/latest" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)}"
if [ -z "$TAG" ]; then
  echo "click install: could not resolve latest release tag" >&2
  exit 1
fi

mkdir -p "$BINDIR"
TMP="$(mktemp -d "$BINDIR/.click-install.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

BASE_URL="https://github.com/$REPO/releases/download/$TAG"
curl -q -fsSL --proto '=https' --tlsv1.2 -o "$TMP/click" -- "$BASE_URL/$ASSET"
curl -q -fsSL --proto '=https' --tlsv1.2 -o "$TMP/SHA256SUMS" -- "$BASE_URL/SHA256SUMS"

EXPECTED="$(awk -v asset="$ASSET" '$2 == asset { print tolower($1); exit }' "$TMP/SHA256SUMS")"
if [ -z "$EXPECTED" ]; then
  echo "click install: checksum entry missing for $ASSET" >&2
  exit 1
fi

if command -v shasum >/dev/null 2>&1; then
  ACTUAL="$(shasum -a 256 "$TMP/click" | awk '{print tolower($1)}')"
else
  ACTUAL="$(sha256sum "$TMP/click" | awk '{print tolower($1)}')"
fi

if [ "$ACTUAL" != "$EXPECTED" ]; then
  echo "click install: SHA-256 mismatch (expected $EXPECTED, got $ACTUAL)" >&2
  exit 1
fi

if [ -n "${XDG_CACHE_HOME:-}" ]; then
  CACHE_DIR="$XDG_CACHE_HOME/click"
elif [ "$OS" = "macos" ]; then
  CACHE_DIR="$HOME/Library/Caches/click"
else
  CACHE_DIR="$HOME/.cache/click"
fi
mkdir -p "$CACHE_DIR"
if [ -x "$BINDIR/click" ]; then
  cp "$BINDIR/click" "$CACHE_DIR/click.rollback"
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$CACHE_DIR/click.rollback" | awk '{print tolower($1)}' > "$CACHE_DIR/click.rollback.sha256"
  else
    sha256sum "$CACHE_DIR/click.rollback" | awk '{print tolower($1)}' > "$CACHE_DIR/click.rollback.sha256"
  fi
fi

chmod 0755 "$TMP/click"
mv -f "$TMP/click" "$BINDIR/click"
echo "Installed click $TAG to $BINDIR/click (verified SHA-256)"
