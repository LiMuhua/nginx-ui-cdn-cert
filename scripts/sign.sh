#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
cd "$ROOT"

NGINX_UI="${NGINX_UI:-nginx-ui}"

if [ -z "${KEY_DIR:-}" ]; then
	echo "KEY_DIR is required and must point outside the repository" >&2
	exit 1
fi
if [ ! -d "$KEY_DIR" ]; then
	echo "KEY_DIR is not a directory: $KEY_DIR" >&2
	exit 1
fi
KEY_DIR_ABS="$(cd "$KEY_DIR" && pwd -P)"

# Windows and macOS filesystems are case-insensitive by default, so compare
# the folded paths there. Linux stays case-sensitive.
case "$(uname -s)" in
MINGW* | MSYS* | CYGWIN* | Darwin*)
	ROOT_CMP="$(printf '%s' "$ROOT" | tr '[:upper:]' '[:lower:]')"
	KEY_DIR_CMP="$(printf '%s' "$KEY_DIR_ABS" | tr '[:upper:]' '[:lower:]')"
	;;
*)
	ROOT_CMP="$ROOT"
	KEY_DIR_CMP="$KEY_DIR_ABS"
	;;
esac
case "$KEY_DIR_CMP" in
"$ROOT_CMP" | "$ROOT_CMP"/*)
	echo "KEY_DIR must be outside the repository: $KEY_DIR_ABS" >&2
	exit 1
	;;
esac
if [ -L "$KEY_DIR_ABS/signing.key" ]; then
	echo "signing.key must not be a symlink: $KEY_DIR_ABS/signing.key" >&2
	exit 1
fi
if [ ! -f "$KEY_DIR_ABS/signing.key" ]; then
	echo "missing signing.key in KEY_DIR: $KEY_DIR_ABS" >&2
	exit 1
fi

if [ -n "${SIGNER_DIR:-}" ]; then
	if [ ! -d "$SIGNER_DIR" ]; then
		echo "SIGNER_DIR is not a directory: $SIGNER_DIR" >&2
		exit 1
	fi
	SIGNER_DIR_ABS="$(cd "$SIGNER_DIR" && pwd -P)"
else
	SIGNER_DIR_ABS="$KEY_DIR_ABS"
fi
if [ ! -d "$SIGNER_DIR_ABS" ]; then
	echo "SIGNER_DIR is not a directory: $SIGNER_DIR_ABS" >&2
	exit 1
fi
for file in plugin.signer plugin.signer.minisig; do
	if [ ! -f "$SIGNER_DIR_ABS/$file" ]; then
		echo "missing $file in SIGNER_DIR: $SIGNER_DIR_ABS" >&2
		exit 1
	fi
done

if ! command -v "$NGINX_UI" >/dev/null 2>&1 && [ ! -f "$NGINX_UI" ]; then
	echo "nginx-ui not found: $NGINX_UI" >&2
	exit 1
fi

manifest="plugin.json"
version="$(sed -n -E 's/^[[:space:]]*"version"[[:space:]]*:[[:space:]]*"([^"]*)".*$/\1/p' "$manifest" | head -n 1)"
id="$(sed -n -E 's/^[[:space:]]*"id"[[:space:]]*:[[:space:]]*"([^"]*)".*$/\1/p' "$manifest" | head -n 1)"
if [ -z "$version" ] || [ -z "$id" ]; then
	echo "cannot read id and version from $manifest" >&2
	exit 1
fi

# The signer certificate is bound to a plugin id. Refuse to pack a package
# whose manifest id differs from the signer's trusted comment.
signer_comment="$(grep -m 1 '^trusted comment:' "$SIGNER_DIR_ABS/plugin.signer.minisig" || true)"
case "$signer_comment" in
*"signer:${id}"*) ;;
*)
	echo "plugin.signer.minisig trusted comment does not contain signer:${id}" >&2
	echo "the signer certificate was issued for a different plugin id; re-certify it (see keys/README.md)" >&2
	exit 1
	;;
esac

unsigned="release/${id}-${version}.tar.gz"
if [ ! -f "$unsigned" ]; then
	bash "$ROOT/scripts/pack.sh"
fi
if [ ! -f "$unsigned" ]; then
	echo "unsigned package was not produced: $unsigned" >&2
	exit 1
fi

mkdir -p release/signed
out="release/signed/${id}-${version}.tar.gz"
rm -f "$out" "$out.sha256"
"$NGINX_UI" plugin pack ./package "$out" --key "$KEY_DIR_ABS/signing.key" --signer "$SIGNER_DIR_ABS"

if command -v sha256sum >/dev/null 2>&1; then
	sha256="$(sha256sum "$out" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
	sha256="$(shasum -a 256 "$out" | awk '{print $1}')"
else
	echo "sha256sum or shasum is required to print the package checksum" >&2
	exit 1
fi
printf '%s  %s\n' "$sha256" "$(basename "$out")" > "$out.sha256"

echo "signed: $(pwd)/$out"
echo "sha256: $sha256"
