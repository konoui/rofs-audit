package cgroup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestContainerID(t *testing.T) {
	id := strings.Repeat("0a", 32)
	ecs := strings.Repeat("0a", 16) + "-1234567890"
	for path, want := range map[string]string{
		"/system.slice/docker-" + id + ".scope":                id,
		"/kubepods.slice/pod1/cri-containerd-" + id + ".scope": id,
		"/ecs/" + strings.Repeat("0b", 16) + "/" + ecs:         ecs,
		"/system.slice/sshd.service":                           "",
	} {
		if got := ContainerID(path); got != want {
			t.Errorf("ContainerID(%q) = %q, want %q", path, got, want)
		}
	}
}

func TestHasContainer(t *testing.T) {
	root := t.TempDir()
	if HasContainer(root, "") {
		t.Error("found a container in an empty hierarchy")
	}
	if err := os.Mkdir(filepath.Join(root, "docker-"+strings.Repeat("0a", 32)+".scope"), 0o755); err != nil {
		t.Fatal(err)
	}
	if !HasContainer(root, "") || !HasContainer(root, "0a0a") {
		t.Error("a running container was not found")
	}
	if HasContainer(root, "ffff") {
		t.Error("found a container that does not exist")
	}
}

func TestLevelsToPod(t *testing.T) {
	id := strings.Repeat("0a", 32)
	for path, want := range map[string]int{ // 0: not in a pod
		"/kubepods.slice/kubepods-pod1.slice/cri-containerd-" + id + ".scope":        1,
		"/kubepods.slice/kubepods-pod1.slice/cri-containerd-" + id + ".scope/init/x": 3,
		"/ecs/task/" + id:                       1,
		"/docker/" + id + "/kubelet/pod1/" + id: 1, // kind
		".../pod1/" + id:                        1,
		"/" + id:                                0,
		"/user.slice/session-1.scope":           0,
		"/":                                     0,
	} {
		if got, ok := LevelsToPod(path); ok != (want > 0) || ok && got != want {
			t.Errorf("LevelsToPod(%q) = %d, %t", path, got, ok)
		}
	}
}
