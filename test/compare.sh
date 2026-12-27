#!/bin/bash
# Performs the same file operations in containers with a read-only and with a writable
# root filesystem. What fails with EROFS in the first has to be reported for the second.
# Everything else has to end the same way in both.
#
#   test/compare.sh [arguments of docker run]
#
# SEED and COUNT choose the random operations, ROFS_AUDIT another binary.
set -euo pipefail
cd "$(dirname "$0")/.."
seed=${SEED:-$RANDOM} count=${COUNT:-1000} binary=${ROFS_AUDIT:-$PWD/rofs-audit}
id=rofs-compare-$$
dir=$(mktemp -d)
trap 'docker rm -f $id >/dev/null 2>&1; docker rmi $id >/dev/null; rm -rf "$dir"' EXIT

CGO_ENABLED=0 GOOS=linux GOARCH=$(docker version --format '{{.Server.Arch}}') go build -o "$dir/fileops" ./test/fileops
docker build -q --provenance=false -t $id -f - "$dir" >/dev/null <<END
FROM alpine
COPY fileops /
RUN ["/fileops", "prepare", "/", "$count"]
END
touch "$dir/app.conf"
echo "SEED=$seed COUNT=$count"

# The volumes of each container. The second one has the files of the container runtime
# on a volume, the third one brings its own /etc/hosts.
names=(plain etc-volume own-hosts)
fileops() {
  local name=$1 volumes=(-v /vol -v "$dir/app.conf:/vol.conf")
  shift
  case $name in
  etc-volume) volumes+=(-v /etc) ;;
  own-hosts) volumes+=(-v "$dir/app.conf:/etc/hosts") ;;
  esac
  docker run --rm --hostname "$name-$$" "${volumes[@]}" "$@" $id /fileops run "$seed" "$count"
}
all() {
  local pids=() name
  for name in "${names[@]}"; do fileops "$name" "${@:2}" >"$dir/$name.$1" & pids+=($!); done
  for name in "${pids[@]}"; do wait "$name"; done
}

all read-only --read-only
docker run -d --name $id --read-only --network none --cap-drop ALL --cap-add BPF --cap-add PERFMON \
  -v "$binary:/rofs-audit:ro" "$@" alpine /rofs-audit run --json >/dev/null
for _ in $(seq 100); do
  if docker exec $id /rofs-audit ready 2>/dev/null; then break; fi
  sleep 0.1
done
docker exec $id /rofs-audit ready || { docker logs $id; exit 1; }
all writable
docker stop $id >/dev/null
docker logs $id 2>/dev/null >"$dir/report.json"

docker run --rm -v "$dir:/dir:ro" $id /fileops compare /dir/report.json \
  $(for name in "${names[@]}"; do echo "$name-$$=/dir/$name.read-only,/dir/$name.writable"; done)
