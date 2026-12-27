#!/bin/bash
# Audits containers on two unusual hosts, both of them Docker in Docker:
# - With the vfs storage driver, there is no overlayfs. The root filesystem of a container
#   is a directory on the filesystem of the host.
# - The root directory of the host is mounted on another one. It depends on the kernel and
#   on how it was booted how many mounts are below it.
set -euo pipefail
cd "$(dirname "$0")/.."

inner() { docker exec rofs-host docker "$@"; }

# audit <command that starts dockerd> <arguments of docker run>
audit() {
  local dockerd=$1
  shift
  echo "--- $dockerd"
  docker run -d --name rofs-host --privileged -v "$PWD/rofs-audit:/rofs-audit:ro" "$@" \
    docker:29-dind sh -ec "$dockerd" >/dev/null
  for _ in $(seq 100); do
    if inner info >/dev/null 2>&1; then break; fi
    sleep 0.3
  done
  docker save alpine | docker exec -i rofs-host docker load -q

  inner run -d --name audit --read-only --network none --cap-drop ALL --cap-add BPF --cap-add PERFMON \
    -v /rofs-audit:/rofs-audit:ro "$@" alpine /rofs-audit run >/dev/null
  for _ in $(seq 100); do
    if inner exec audit /rofs-audit ready 2>/dev/null; then break; fi
    sleep 0.1
  done
  inner run --rm --hostname writes -v data:/data alpine sh -c 'mkdir /made && echo x >/etc/written'
  inner run --rm --hostname clean -v data:/data alpine sh -c 'mkdir -p /usr/lib /data/new && echo x >/data/file'
  inner stop audit >/dev/null
  inner logs audit >"$dir/report" 2>&1
  [ "$(inner wait audit)" = 1 ]
  grep -E ' (writes|clean) |runc:' "$dir/report" || true # dockerd itself also runs in a container here
  grep -q ' writes .* /made ' "$dir/report"
  grep -q ' writes .* /etc/written ' "$dir/report"
  if grep -E ' clean |runc:' "$dir/report"; then echo "FAIL: nothing else writes"; return 1; fi
  docker rm -f -v rofs-host >/dev/null
}

dir=$(mktemp -d)
trap 'docker rm -f -v rofs-host >/dev/null 2>&1; rm -rf "$dir"' EXIT
docker pull -q alpine >/dev/null
audit 'exec dockerd --storage-driver vfs' "$@"
audit 'mkdir /root2; mount --rbind / /root2; exec chroot /root2 dockerd --storage-driver overlay2' "$@"
