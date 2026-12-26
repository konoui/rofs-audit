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

func TestOutside(t *testing.T) {
	id := strings.Repeat("0a", 32)
	pod := "/kubepods.slice/pod1.slice/"
	container := pod + "crio-" + id + ".scope"
	for _, c := range []struct {
		other, path string
		want        bool
	}{
		{"/system.slice/containerd.service", container, true},
		{"/system.slice/containerd.service", container + "/container", true},
		{pod + "crio-conmon-" + id + ".scope", container, true},
		{"/", container, true},
		{"/docker/" + id, "/docker/" + id + "/kubepods/" + id, true}, // kind
		{container, container, false},
		{container, container + "/inner", false},
		{container + "/init.scope", container + "/system.slice/x.service", false},
		{"...", container, false},
		{"/system.slice/containerd.service", "..." + container, false},
		{"/system.slice/containerd.service", "/user.slice", false},
	} {
		if got := Outside(c.other, c.path); got != c.want {
			t.Errorf("Outside(%q, %q) = %t", c.other, c.path, got)
		}
	}
}
