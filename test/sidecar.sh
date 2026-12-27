#!/bin/bash
# Checks that "run --sidecar" audits its own pod and no other one. Containers
# with the same parent cgroup stand in for a pod.
set -euo pipefail
cd "$(dirname "$0")/.."

pod() {
  if [ "$(docker info --format '{{.CgroupDriver}}')" = systemd ]; then
    echo "rofspod$1.slice"
  else
    echo "/rofspod$1"
  fi
}

dir=$(mktemp -d)
trap 'docker rm -f rofs-sidecar >/dev/null; rm -rf "$dir"' EXIT
docker run -d --name rofs-sidecar --cgroup-parent "$(pod 1)" --network none \
  --cap-add BPF --cap-add PERFMON -v "$PWD/rofs-audit:/rofs-audit:ro" "$@" \
  alpine /rofs-audit run --sidecar >/dev/null
for _ in $(seq 100); do
  if docker exec rofs-sidecar /rofs-audit ready 2>/dev/null; then break; fi
  sleep 0.1
done
docker exec rofs-sidecar /rofs-audit ready || { docker logs rofs-sidecar; exit 1; }

docker run --rm --cgroup-parent "$(pod 1)" --hostname same-pod alpine mkdir /same
docker run --rm --cgroup-parent "$(pod 2)" --hostname other-pod alpine mkdir /other
docker stop rofs-sidecar >/dev/null
docker logs rofs-sidecar 2>&1 | tee "$dir/report"
[ "$(docker wait rofs-sidecar)" = 1 ]
grep -q ' same-pod .* /same ' "$dir/report"
if grep -q other-pod "$dir/report"; then exit 1; fi
