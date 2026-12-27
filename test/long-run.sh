#!/bin/bash
# Checks what a long audit depends on: violations are printed while it runs, an application
# that keeps creating files with new names fills neither the report nor the memory, and an
# operation that never changes anything is not reported however often it is repeated.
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
docker run --rm --hostname long-names alpine sh -c 'echo x >/etc/first
  i=0; while [ $i -lt 200000 ]; do : >/tmp/$i; i=$((i + 1)); done
  echo x >/etc/last'
sleep 7
docker kill rofs-long >/dev/null # no chance to print anything else
[ "$(docker inspect -f '{{.State.OOMKilled}}' rofs-long)" = false ]
docker logs rofs-long >"$dir/report" 2>"$dir/log"
cat "$dir/log"
grep -vE ' /tmp/[0-9]+ ' "$dir/report"
for path in /etc/first /etc/last '/tmp/\*'; do
  grep -q " long-names .* $path " "$dir/report" || { echo "FAIL: $path was not printed"; exit 1; }
done
lines=$(wc -l <"$dir/report")
[ "$lines" -lt 300 ] || { echo "FAIL: $lines lines"; exit 1; }
if grep ' long-busy ' "$dir/report"; then echo "FAIL: nothing else writes"; exit 1; fi
if grep -i 'not reliable' "$dir/log"; then echo "FAIL: operations were lost"; exit 1; fi
echo "PASS: $lines lines"
