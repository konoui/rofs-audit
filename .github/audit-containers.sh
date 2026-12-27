#!/bin/bash
# Audits real containers and compares the exit code and report with what a
# read-only root filesystem does to them. The arguments are the command that
# starts rofs-audit.
set -euo pipefail
rofs_audit=("$@")

docker pull -q alpine

# audit <expected exit code> <arguments of docker run>
audit() {
  local expected=$1 code=0
  shift
  rm -f log.txt # the loop below must not read the previous one
  "${rofs_audit[@]}" run --duration 10s >report.txt 2>log.txt &
  local pid=$!
  until grep -qs Auditing log.txt; do
    kill -0 "$pid" 2>/dev/null || { cat log.txt; return 1; }
    sleep 0.2
  done
  docker run --rm "$@"
  wait "$pid" || code=$?
  echo "--- $*: exit code $code, expected $expected"
  cat log.txt report.txt
  [ "$code" = "$expected" ]
}

audit 1 alpine sh -c 'mkdir /made && echo x >/etc/written'
grep -q ' /made ' report.txt
grep -q ' /etc/written ' report.txt

# Neither mkdir nor flock changes the root filesystem, because everything exists. One
# container already does this when the audit starts, and still when it ends.
docker run -d --name busy alpine sh -c 'while :; do mkdir -p /usr/lib; usleep 5000; done' >/dev/null
trap 'docker rm -f busy >/dev/null' EXIT
audit 0 --tmpfs /data alpine sh -c 'mkdir -p /usr/local/bin /data/new && flock /etc/passwd echo x >/data/file'
docker rm -f busy >/dev/null
trap - EXIT

# Docker's default seccomp profile forbids io_uring, Kubernetes by default does not.
audit 1 --security-opt seccomp=unconfined -v "$PWD/uringmkdir:/uringmkdir:ro" alpine /uringmkdir /uring
grep -q '/uringmkdir .* io_uring ' report.txt
