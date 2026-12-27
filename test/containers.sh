#!/bin/bash
# Audits real containers and compares the exit code and report with what a
# read-only root filesystem does to them. The arguments are the command that
# starts rofs-audit.
set -euo pipefail
cd "$(dirname "$0")/.."
. test/lib.sh
rofs_audit=("$@")
dir=$(mktemp -d)
trap 'docker rm -f busy >/dev/null 2>&1; rm -rf "$dir"' EXIT

build -o "$dir/uringmkdir" ./test/uringmkdir
docker pull -q alpine
docker pull -q debian:stable-slim

# audit <expected exit code> <arguments of docker run>
audit() {
  local expected=$1 code=0
  shift
  rm -f "$dir/log" # the loop below must not read the previous one
  "${rofs_audit[@]}" run --duration 10s >"$dir/report" 2>"$dir/log" &
  local pid=$!
  until grep -qs Auditing "$dir/log"; do
    kill -0 "$pid" 2>/dev/null || { cat "$dir/log"; return 1; }
    sleep 0.2
  done
  docker run --rm "$@"
  wait "$pid" || code=$?
  echo "--- $*: exit code $code, expected $expected"
  cat "$dir/log" "$dir/report"
  [ "$code" = "$expected" ]
}

# The mounts that --read-only changes. Besides the root, these are files that Docker
# mounts; is_runtime_file() in bpf/audit.bpf.c has to know all of them.
read_only() { docker run --rm "$@" alpine awk '$6 ~ /^ro/ {print $5}' /proc/self/mountinfo | sort; }
changed=$(comm -13 <(read_only) <(read_only --read-only) | xargs)
echo "--read-only changes: $changed"
[ "$changed" = '/ /etc/hostname /etc/hosts /etc/resolv.conf' ]

# Debian, because "test -w" of Alpine does not ask the kernel.
audit 1 debian:stable-slim sh -c 'mkdir /made && echo x >/etc/written
  chmod 600 /etc/hosts; test -w /etc/hostname; truncate -c -s 0 /etc/resolv.conf'
for path in /made /etc/written /etc/hosts /etc/hostname /etc/resolv.conf; do
  grep -q " $path " "$dir/report" || { echo "FAIL: $path was missed"; exit 1; }
done

# Neither mkdir nor flock changes the root filesystem, because everything exists, and
# app.conf is a volume. One container already runs mkdir when the audit starts, and still
# when it ends.
docker run -d --name busy alpine sh -c 'while :; do mkdir -p /usr/lib; usleep 5000; done' >/dev/null
touch "$dir/app.conf"
audit 0 --tmpfs /data -v "$dir/app.conf:/etc/app.conf" alpine sh -c '
  mkdir -p /usr/local/bin /data/new && flock /etc/passwd echo x >/data/file && echo x >>/etc/app.conf'

# Docker's default seccomp profile forbids io_uring, Kubernetes by default does not.
audit 1 --security-opt seccomp=unconfined -v "$dir/uringmkdir:/uringmkdir:ro" alpine /uringmkdir /uring
grep -q '/uringmkdir .* io_uring ' "$dir/report"
