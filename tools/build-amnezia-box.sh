#!/usr/bin/env bash
# Запуск из venv с requirements-dev.txt и Go 1.25.5. Результат — каталог из первого аргумента.
set -euo pipefail
cd "$(dirname "$0")/.."
project=$PWD
mkdir -p "${1:?Укажите каталог артефактов}"
dist=$(realpath "$1")
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export GOTOOLCHAIN=local GOWORK=off CGO_ENABLED=0 GOFLAGS=-buildvcs=false
if [[ $(go env GOVERSION) != go1.25.5 ]]; then
    echo "Требуется Go 1.25.5" >&2
    exit 1
fi
read -r version sha url < <(python -c 'import awg_build as a; print(a.VERSION, a.SOURCE_SHA, a.source_info("amd64")["url"])')
source_file="amnezia-box-$version-source.tar.gz"
curl -fsSL --retry 3 "$url" -o "$dist/$source_file"
echo "$sha  $dist/$source_file" | sha256sum --check
tar -xzf "$dist/$source_file" -C "$tmp" --strip-components=1
(
    cd "$tmp"
    cp LICENSE "$dist/LICENSE-amnezia-box"
    go build -o "$tmp/peer" "$project/tests/awg_peer.go"
    for arch in amd64 arm64; do
        GOOS=linux GOARCH="$arch" make -f Makefile.amnezia build VERSION="v$version" OUTPUT="$dist/amnezia-box-linux-$arch"
    done
)
PP_TEST_AWG_BOX="$dist/amnezia-box-linux-$(go env GOHOSTARCH)" PP_TEST_AWG_PEER="$tmp/peer" \
    python -m pytest tests/test_awg_import.py
(
    cd "$dist"
    sha256sum amnezia-box-linux-{amd64,arm64} "$source_file" LICENSE-amnezia-box > SHA256SUMS
)
