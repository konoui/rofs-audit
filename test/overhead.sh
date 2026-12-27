#!/bin/bash
# Measures how long it takes to open a file without an audit, with ./rofs-audit, and with
# each binary in the arguments, for example one built before a change. Nothing else
# should run meanwhile.
set -euo pipefail
cd "$(dirname "$0")/.."
dir=$(mktemp -d)
trap 'docker rm -f rofs-overhead >/dev/null 2>&1; rm -rf "$dir"' EXIT

CGO_ENABLED=0 GOOS=linux GOARCH=$(docker version --format '{{.Server.Arch}}') go build -o "$dir/fileops" ./test/fileops
bench() { docker run --rm --tmpfs /data -v "$dir/fileops:/fileops:ro" alpine /fileops bench /data; }

echo "no audit"
bench
for binary in "$PWD/rofs-audit" "$@"; do
  docker run -d --name rofs-overhead --cap-add BPF --cap-add PERFMON -v "$(realpath "$binary"):/rofs-audit:ro" \
    alpine /rofs-audit run >/dev/null
  until docker exec rofs-overhead /rofs-audit ready 2>/dev/null; do sleep 0.1; done
  echo "$binary"
  bench
  docker rm -f rofs-overhead >/dev/null
done
