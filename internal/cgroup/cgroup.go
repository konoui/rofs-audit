// Package cgroup finds container IDs in cgroup paths.
package cgroup

import (
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"
)

// Docker, containerd and CRI-O use 64 hex digits; ECS tasks may use
// 32 hex digits followed by a number.
var containerID = regexp.MustCompile(`[0-9a-f]{64}|[0-9a-f]{32}-[0-9]+`)

// ContainerID extracts the innermost container ID from a cgroup path.
func ContainerID(path string) string {
	all := containerID.FindAllString(path, -1)
	if len(all) == 0 {
		return ""
	}
	return all[len(all)-1]
}

// LevelsToPod returns how far above path the parent of its innermost container
// is. In Kubernetes and ECS this is the pod or task. It fails if path is not in a
// container or the parent is the root, which holds the whole host.
func LevelsToPod(path string) (int, bool) {
	names := strings.Split(path, "/")
	for i := len(names) - 1; i > 0; i-- {
		if ContainerID(names[i]) != "" {
			return len(names) - i, names[i-1] != ""
		}
	}
	return 0, false
}

// HasContainer reports whether the cgroup v2 hierarchy mounted at root shows a
// container whose ID contains text. In a container it usually does not show the
// other ones.
func HasContainer(root, text string) bool {
	found := false
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil // cgroups come and go while walking
		}
		if id := ContainerID(path); id != "" && strings.Contains(id, text) {
			found = true
			return fs.SkipAll
		}
		return nil
	})
	return found
}
