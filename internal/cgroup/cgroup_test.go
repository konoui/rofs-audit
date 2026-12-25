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
	r := NewResolver(root)
	if r.HasContainer("") {
		t.Error("found a container in an empty hierarchy")
	}
	// Started after the first scan.
	if err := os.Mkdir(filepath.Join(root, "docker-"+strings.Repeat("0a", 32)+".scope"), 0o755); err != nil {
		t.Fatal(err)
	}
	if !r.HasContainer("") || !r.HasContainer("0a0a") {
		t.Error("a running container was not found")
	}
	if r.HasContainer("ffff") {
		t.Error("found a container that does not exist")
	}
}
