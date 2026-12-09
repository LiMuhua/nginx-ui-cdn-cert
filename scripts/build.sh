#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
cd "$ROOT"

GO="${GO:-go}"
if ! command -v "$GO" >/dev/null 2>&1; then
	echo "go not found; set GO to the Go >= 1.27.1 binary" >&2
	exit 1
fi

export CGO_ENABLED=0
# Never let the go command download a toolchain behind the user's back.
export GOTOOLCHAIN="${GOTOOLCHAIN:-local}"

"$GO" version

targets=(
	"linux amd64"
	"linux arm64"
	"windows amd64"
	"darwin arm64"
)

mkdir -p dist
for target in "${targets[@]}"; do
	read -r goos goarch <<<"$target"
	out="dist/${goos}-${goarch}/aliyun-cdn-cert"
	if [ "$goos" = "windows" ]; then
		out="${out}.exe"
	fi
	mkdir -p "$(dirname "$out")"
	echo "building ${goos}/${goarch} -> ${out}"
	GOOS="$goos" GOARCH="$goarch" "$GO" build \
		-trimpath \
		-buildvcs=false \
		-gcflags=all=-l \
		-ldflags "-s -w -buildid=" \
		-o "$out" ./cmd/cdn-cert
done

echo "build complete: $(pwd)/dist"
