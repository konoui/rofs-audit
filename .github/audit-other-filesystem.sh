#!/bin/bash
# Checks that containers without overlayfs are audited, too: with Docker's vfs storage
# driver, their root filesystem is a directory on the filesystem of the host.
set -euo pipefail

inner() { docker exec rofs-vfs docker "$@"; }

trap 'docker rm -f -v rofs-vfs >/dev/null' EXIT
docker run -d --name rofs-vfs --privileged -v "$PWD/rofs-audit:/rofs-audit:ro" "$@" \
  docker:29-dind dockerd --storage-driver vfs >/dev/null
for _ in $(seq 100); do
  if inner info >/dev/null 2>&1; then break; fi
  sleep 0.3
done
docker pull -q alpine >/dev/null
docker save alpine | docker exec -i rofs-vfs docker load -q

inner run -d --name audit --read-only --network none --cap-drop ALL --cap-add BPF --cap-add PERFMON \
  -v /rofs-audit:/rofs-audit:ro "$@" alpine /rofs-audit run >/dev/null
for _ in $(seq 100); do
  if inner exec audit /rofs-audit ready 2>/dev/null; then break; fi
  sleep 0.1
done
inner run --rm --hostname writes -v data:/data alpine sh -c 'mkdir /made && echo x >/etc/written'
inner run --rm --hostname clean -v data:/data alpine sh -c 'mkdir -p /usr/lib /data/new && echo x >/data/file'
inner stop audit >/dev/null
inner logs audit >report.txt 2>&1
[ "$(inner wait audit)" = 1 ]
grep -E ' (writes|clean) ' report.txt # dockerd itself also runs in a container here
grep -q ' writes .* /made ' report.txt
grep -q ' writes .* /etc/written ' report.txt
if grep -q ' clean ' report.txt; then exit 1; fi
