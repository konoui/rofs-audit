#!/bin/bash
# Audits the pods in kind-pods.yaml and examples/sidecar.yaml in a new Kubernetes
# cluster. Needs kind, Docker and ./rofs-audit for the same architecture.
set -euo pipefail
name=rofs-audit-test node=rofs-audit-test-control-plane
dir=$(mktemp -d)
trap 'kind delete cluster --name $name --kubeconfig "$dir/config"; docker rmi rofs-audit:local >/dev/null; rm -rf "$dir"' EXIT

# Not the kubectl of this machine, which may be connected to another cluster.
k() { docker exec -i $node kubectl --kubeconfig /etc/kubernetes/admin.conf "$@"; }
manifest() { sed -E 's/# (volume)/\1/' "examples/$1.yaml"; } # with /boot
succeeded() { k wait --for=jsonpath='{.status.phase}'=Succeeded --timeout=60s "$@" >/dev/null; }

cp rofs-audit "$dir"
printf 'FROM scratch\nCOPY rofs-audit /\nENTRYPOINT ["/rofs-audit"]\n' >"$dir/Dockerfile"
boot=
if [ -d /boot ]; then boot="extraMounts: [{hostPath: /boot, containerPath: /boot, readOnly: true}]"; fi
docker build -q --provenance=false -t rofs-audit:local "$dir" &
kind create cluster --name $name --kubeconfig "$dir/config" --wait 120s --config - <<END
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
  - role: control-plane
    $boot
containerdConfigPatches:
  - |
    [plugins."io.containerd.grpc.v1.cri".containerd.runtimes.crun]
      runtime_type = "io.containerd.runc.v2"
      base_runtime_spec = "/etc/containerd/cri-base.json"
      [plugins."io.containerd.grpc.v1.cri".containerd.runtimes.crun.options]
        BinaryName = "/usr/bin/crun"
        SystemdCgroup = true
END
wait
kind load docker-image rofs-audit:local --name $name
docker exec $node sh -ec 'apt-get -qq update; apt-get -qq install -y crun dbus; systemctl start dbus' >/dev/null 2>&1

manifest daemonset | k apply -f -
k rollout status daemonset/rofs-audit --timeout=60s
k logs -f daemonset/rofs-audit >"$dir/daemon.txt" 2>&1 &
k apply -f - <.github/kind-pods.yaml
pods=$(sed -n 's/^metadata: {name: \(.*-.*\)}/\1/p' .github/kind-pods.yaml)
succeeded $(printf 'pod/%s ' $pods) || { k get pods; k get events | grep Warning; exit 1; }
k delete daemonset/rofs-audit
wait
cat "$dir/daemon.txt"

failed=0
for pod in $pods; do
  case $pod in
  clean-*) if grep " $pod " "$dir/daemon.txt"; then echo "FAIL: $pod wrote nothing"; failed=1; fi ;;
  *) grep -q " $pod .*/found " "$dir/daemon.txt" || { echo "FAIL: $pod was missed"; failed=1; } ;;
  esac
done

manifest sidecar | k apply -f -
succeeded pod/app
k logs app -c rofs-audit
code=$(k get pod app -o jsonpath='{.status.initContainerStatuses[0].state.terminated.exitCode}')
[ "$code" = 0 ] || { echo "FAIL: the sidecar exited with $code"; failed=1; }
exit $failed
