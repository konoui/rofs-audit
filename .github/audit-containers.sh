#!/bin/bash
# Audits real containers and compares the exit code and report with what a
# read-only root filesystem does to them. The arguments are the command that
# starts rofs-audit.
set -euo pipefail
rofs_audit=("$@")

docker pull -q alpine

# audit <expected exit code> <command in the container>
audit() {
  local expected=$1 code=0
  "${rofs_audit[@]}" run --duration 10s >report.txt 2>log.txt &
  local pid=$!
  until grep -q Auditing log.txt; do
    kill -0 "$pid" 2>/dev/null || { cat log.txt; return 1; }
    sleep 0.2
  done
  docker run --rm --tmpfs /data alpine sh -c "$2"
  wait "$pid" || code=$?
  echo "--- $2: exit code $code, expected $expected"
  cat log.txt report.txt
  [ "$code" = "$expected" ]
}

audit 1 'mkdir /made && echo x >/etc/written'
grep -q ' /made ' report.txt
grep -q ' /etc/written ' report.txt

audit 0 'cat /etc/hostname && echo x >/data/file'
