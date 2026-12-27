# Functions for the scripts in this directory.

# build <arguments of go build>: builds for the machine that Docker runs on
build() { CGO_ENABLED=0 GOOS=linux GOARCH=$(docker version --format '{{.Server.Arch}}') go build "$@"; }

# wait_ready <docker command> <container>: waits until rofs-audit audits in the container
wait_ready() {
  for _ in $(seq 100); do
    if "$1" exec "$2" /rofs-audit ready 2>/dev/null; then return; fi
    sleep 0.1
  done
  "$1" logs "$2"
  return 1
}
