#!/bin/bash
# Checks what a long audit depends on: violations are printed while it runs, an application
# that keeps creating files with new names fills neither the report, the memory, nor the
# event buffer, and an operation that never changes anything is not reported however often
# it is repeated.
# The arguments are options of docker run for rofs-audit.
set -euo pipefail
cd "$(dirname "$0")/.."
. test/lib.sh

dir=$(mktemp -d)
trap 'docker rm -f rofs-long rofs-busy >/dev/null 2>&1; rm -rf "$dir"' EXIT
docker pull -q alpine >/dev/null
docker run -d --name rofs-long --memory 128m --memory-swap 128m --read-only --network none --cap-drop ALL \
  --cap-add BPF --cap-add PERFMON -v "$PWD/rofs-audit:/rofs-audit:ro" "$@" alpine /rofs-audit run --container long- >/dev/null
wait_ready docker rofs-long

docker run -d --name rofs-busy --hostname long-busy alpine sh -c 'while :; do : >>/dev/null; mkdir /usr 2>/dev/null; done' >/dev/null
writers=()
for i in 1 2 3; do
  docker run --rm --hostname long-names$i alpine sh -c 'echo x >/etc/first
    i=0; while [ $i -lt 200000 ]; do : >/tmp/$i; i=$((i + 1)); done
    echo x >/etc/last' &
  writers+=($!)
done
for pid in "${writers[@]}"; do wait "$pid"; done
sleep 7
docker kill rofs-long >/dev/null || true # no chance to print anything else
docker logs rofs-long >"$dir/report" 2>"$dir/log"
cat "$dir/log"
grep -vE ' /tmp/[0-9]+ ' "$dir/report" || true
if [ "$(docker inspect -f '{{.State.OOMKilled}}' rofs-long)" = true ]; then echo "FAIL: out of memory"; exit 1; fi
for i in 1 2 3; do
  for path in /etc/first /etc/last '/tmp/\*'; do
    grep -q " long-names$i .* $path " "$dir/report" || { echo "FAIL: $path was not printed"; exit 1; }
  done
done
lines=$(wc -l <"$dir/report")
[ "$lines" -lt 500 ] || { echo "FAIL: $lines lines"; exit 1; }
if grep ' long-busy ' "$dir/report"; then echo "FAIL: nothing else writes"; exit 1; fi
if grep -i 'not reliable' "$dir/log"; then echo "FAIL: operations were lost"; exit 1; fi
echo "PASS: $lines lines"
