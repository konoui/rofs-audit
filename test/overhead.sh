#!/bin/bash
# Measures how long it takes to open a file without an audit, with ./rofs-audit, and with
# each binary in the arguments, for example one built before a change. Nothing else
# should run meanwhile.
set -euo pipefail
cd "$(dirname "$0")/.."
. test/lib.sh
dir=$(mktemp -d)
trap 'docker rm -f rofs-overhead >/dev/null 2>&1; rm -rf "$dir"' EXIT

build -o "$dir/fileops" ./test/fileops
bench() { docker run --rm --tmpfs /data -v "$dir/fileops:/fileops:ro" alpine /fileops bench /data; }

echo "no audit"
bench
for binary in "$PWD/rofs-audit" "$@"; do
  docker run -d --name rofs-overhead --cap-add BPF --cap-add PERFMON -v "$(realpath "$binary"):/rofs-audit:ro" \
    alpine /rofs-audit run >/dev/null
  wait_ready docker rofs-overhead
  echo "$binary"
  bench
  docker rm -f rofs-overhead >/dev/null
done
