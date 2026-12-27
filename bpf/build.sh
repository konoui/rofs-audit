#!/bin/sh
# Builds internal/probe/audit_*.o, or the same files in another directory, in a
# container. The image and the packages are pinned, so everybody gets the same files.
set -eu
cd "$(dirname "$0")/.."
out=${1:-internal/probe}
mkdir -p "$out"

docker build -q -t rofs-audit-build - >/dev/null <<'DOCKERFILE'
FROM debian@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
RUN rm /etc/apt/sources.list.d/* && \
  for suite in debian:trixie debian:trixie-updates debian-security:trixie-security; do \
    echo "deb [check-valid-until=no] http://snapshot.debian.org/archive/${suite%:*}/20261220T000000Z ${suite#*:} main"; \
  done >/etc/apt/sources.list && \
  apt-get -qq update && \
  DEBIAN_FRONTEND=noninteractive apt-get -qq install -y --no-install-recommends \
    clang-18 llvm-18 libbpf-dev linux-libc-dev >/dev/null
DOCKERFILE

docker run --rm -i -v "$PWD/bpf:/src:ro" -v "$(cd "$out" && pwd):/out" rofs-audit-build sh -eu <<'SCRIPT'
cd /src
for target in amd64:x86 arm64:arm64; do
  object=/out/audit_${target%:*}.o
  clang-18 -O2 -g -Wall -Werror -target bpf -mcpu=v3 "-D__TARGET_ARCH_${target#*:}" \
    -idirafter "/usr/include/$(uname -m)-linux-gnu" -c audit.bpf.c -o "$object"
  llvm-strip-18 -g "$object"
done
SCRIPT
