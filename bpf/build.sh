#!/bin/sh
# Builds internal/probe/audit_*.o in a container. The image and the packages are
# pinned, so everybody gets the same files.
set -eu
cd "$(dirname "$0")/.."
out=${1:-internal/probe}
mkdir -p "$out"

docker run --rm -i -v "$PWD/bpf:/src:ro" -v "$(cd "$out" && pwd):/out" \
  debian@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 \
  sh -eu <<'SCRIPT'
rm /etc/apt/sources.list.d/*
cat >/etc/apt/sources.list <<'SOURCES'
deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/20261220T000000Z trixie main
deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/20261220T000000Z trixie-updates main
deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/20261220T000000Z trixie-security main
SOURCES
apt-get -qq update
DEBIAN_FRONTEND=noninteractive apt-get -qq install -y --no-install-recommends clang-18 llvm-18 libbpf-dev linux-libc-dev >/dev/null
cd /src
for target in amd64:x86 arm64:arm64; do
  object=/out/audit_${target%:*}.o
  clang-18 -O2 -g -Wall -Werror -target bpf -mcpu=v3 "-D__TARGET_ARCH_${target#*:}" \
    -idirafter "/usr/include/$(uname -m)-linux-gnu" -c audit.bpf.c -o "$object"
  llvm-strip-18 -g "$object"
done
SCRIPT
