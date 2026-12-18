#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
cd "$ROOT"

manifest="plugin.json"
for file in "$manifest" README.md README.en.md LICENSE keys/primary.pub keys/README.md webapp/icon.png; do
	if [ ! -f "$file" ]; then
		echo "missing required file: $file" >&2
		exit 1
	fi
done
if [ ! -d locales ]; then
	echo "missing required directory: locales" >&2
	exit 1
fi
po_files=()
for file in locales/*.po; do
	if [ -f "$file" ]; then
		po_files+=("${file#locales/}")
	fi
done
if [ "${#po_files[@]}" -lt 14 ]; then
	echo "locales must contain at least 14 PO files, found ${#po_files[@]}" >&2
	exit 1
fi

version="$(sed -n -E 's/^[[:space:]]*"version"[[:space:]]*:[[:space:]]*"([^"]*)".*$/\1/p' "$manifest" | head -n 1)"
id="$(sed -n -E 's/^[[:space:]]*"id"[[:space:]]*:[[:space:]]*"([^"]*)".*$/\1/p' "$manifest" | head -n 1)"
if [ -z "$version" ] || [ -z "$id" ]; then
	echo "cannot read id and version from $manifest" >&2
	exit 1
fi

case "$(uname -s)" in
MINGW* | MSYS* | CYGWIN*)
	echo "warning: packing on Windows cannot preserve executable bits; run scripts/pack.sh on Linux/macOS for release packages" >&2
	;;
esac

# Check every executable path declared in the manifest exists.
while IFS= read -r executable; do
	if [ -z "$executable" ]; then
		continue
	fi
	if [ ! -f "$executable" ]; then
		echo "missing executable declared in $manifest: $executable (run scripts/build.sh first)" >&2
		exit 1
	fi
done < <(grep -o 'dist/[^"]*' "$manifest" || true)

rm -rf package
mkdir -p package release
cp "$manifest" README.md README.en.md LICENSE package/
cp -R dist package/dist
mkdir -p package/keys
cp keys/primary.pub keys/README.md package/keys/
mkdir -p package/webapp
cp webapp/icon.png package/webapp/icon.png
cp -R locales package/locales
chmod +x package/dist/*/cdn-cert package/dist/windows-amd64/cdn-cert.exe 2>/dev/null || true

if find package -type l | grep -q .; then
	echo "package contains a symlink" >&2
	exit 1
fi

# Only the public trust anchor and its README ship; never private keys or backups.
unexpected_key_file="$(find package/keys -type f ! -name primary.pub ! -name README.md -print)"
if [ -n "$unexpected_key_file" ]; then
	echo "package/keys contains an unexpected file: $unexpected_key_file" >&2
	exit 1
fi

# The locales directory carries translation catalogs only.
unexpected_locale_file="$(find package/locales -type f ! -name '*.po' -print)"
if [ -n "$unexpected_locale_file" ]; then
	echo "package/locales contains an unexpected file: $unexpected_locale_file" >&2
	exit 1
fi

out="release/${id}-${version}.tar.gz"
rm -f "$out" "$out.sha256"

tar_flags=()
if tar --help 2>/dev/null | grep -q -- '--sort='; then
	tar_flags+=(--sort=name --mtime='UTC 2020-01-01' --owner=0 --group=0 --numeric-owner)
fi

if [ "${#tar_flags[@]}" -gt 0 ] && tar --help 2>/dev/null | grep -q -- '--mode=' && command -v gzip >/dev/null 2>&1; then
	# Keep the docs at 0644 but mark the dist binaries executable. The second
	# pass appends dist to the same tar, then gzip writes a deterministic
	# stream without the original file name or timestamp.
	tmp_tar="$(mktemp)"
	# Listing webapp and locales as directories archives their directory
	# entries and all contents; listing the files again would duplicate entries.
	tar ${tar_flags[@]+"${tar_flags[@]}"} -cf "$tmp_tar" \
		-C package plugin.json README.md README.en.md LICENSE keys/primary.pub keys/README.md webapp locales
	tar ${tar_flags[@]+"${tar_flags[@]}"} --mode='u+rwx,go+rx' -rf "$tmp_tar" \
		-C package dist
	gzip -n -9 -c "$tmp_tar" >"$out"
	rm -f "$tmp_tar"
else
	tar ${tar_flags[@]+"${tar_flags[@]}"} -czf "$out" \
		-C package plugin.json README.md README.en.md LICENSE keys/primary.pub keys/README.md webapp locales dist
fi

listing="$(tar -tzf "$out")"
if printf '%s\n' "$listing" | grep -q '^\./'; then
	echo "archive entries start with ./" >&2
	exit 1
fi
if printf '%s\n' "$listing" | grep -Eq '^/|(^|/)\.\.($|/)'; then
	echo "archive contains an unsafe path" >&2
	exit 1
fi
if tar -tvzf "$out" | grep -Eq '^[lh]'; then
	echo "archive contains a symlink or hardlink" >&2
	exit 1
fi
if printf '%s\n' "$listing" | grep -Eq '(^|/)backups/|\.(key|pem)$'; then
	echo "archive contains a private key or backup path" >&2
	exit 1
fi
if printf '%s\n' "$listing" | grep -E '^keys/' | grep -Evq '^keys/(README\.md|primary\.pub)$'; then
	echo "archive contains an unexpected file under keys/" >&2
	exit 1
fi
if printf '%s\n' "$listing" | grep -E '^locales/' | grep -Evq '^locales/($|[^/]*\.po$)'; then
	echo "archive contains an unexpected file under locales/" >&2
	exit 1
fi
required_entries=(plugin.json README.md README.en.md LICENSE keys/primary.pub keys/README.md webapp/icon.png locales/)
for po in "${po_files[@]}"; do
	required_entries+=("locales/$po")
done
for file in "${required_entries[@]}"; do
	if ! printf '%s\n' "$listing" | grep -qx "$file"; then
		echo "archive is missing $file" >&2
		exit 1
	fi
done

if command -v sha256sum >/dev/null 2>&1; then
	sha256="$(sha256sum "$out" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
	sha256="$(shasum -a 256 "$out" | awk '{print $1}')"
else
	echo "sha256sum or shasum is required to print the package checksum" >&2
	exit 1
fi
printf '%s  %s\n' "$sha256" "$(basename "$out")" > "$out.sha256"

echo "package: $(pwd)/$out"
echo "sha256:  $sha256"
echo "entries: $(printf '%s\n' "$listing" | wc -l | tr -d ' ')"
