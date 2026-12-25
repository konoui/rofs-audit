// Package cgroup maps cgroup IDs from the kernel to container IDs.
package cgroup

import (
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

// Docker, containerd and CRI-O use 64 hex digits; ECS tasks may use
// 32 hex digits followed by a number.
var containerID = regexp.MustCompile(`[0-9a-f]{64}|[0-9a-f]{32}-[0-9]+`)

// Resolver caches names, because a container's cgroup disappears with it.
type Resolver struct {
	root  string
	paths map[uint64]string
}

// NewResolver reads the cgroup v2 hierarchy mounted at root.
func NewResolver(root string) *Resolver {
	r := &Resolver{root: root, paths: map[uint64]string{}}
	r.scan()
	return r
}

func (r *Resolver) scan() {
	_ = filepath.WalkDir(r.root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil // cgroups come and go while walking
		}
		if info, err := d.Info(); err == nil {
			if st, ok := info.Sys().(*syscall.Stat_t); ok {
				rel, _ := filepath.Rel(r.root, path)
				r.paths[st.Ino] = "/" + rel
			}
		}
		return nil
	})
}

// Path returns the cgroup path of id, or "" if it is unknown.
func (r *Resolver) Path(id uint64) string {
	if _, ok := r.paths[id]; !ok {
		r.scan()
		if _, ok := r.paths[id]; !ok {
			r.paths[id] = "" // do not walk again for the same ID
		}
	}
	return r.paths[id]
}

// HasContainer reports whether a container whose ID contains text is running
// now or was seen in an earlier scan.
func (r *Resolver) HasContainer(text string) bool {
	r.scan()
	for _, path := range r.paths {
		if id := ContainerID(path); id != "" && strings.Contains(id, text) {
			return true
		}
	}
	return false
}

// ContainerID extracts the innermost container ID from a cgroup path.
func ContainerID(path string) string {
	all := containerID.FindAllString(path, -1)
	if len(all) == 0 {
		return ""
	}
	return all[len(all)-1]
}
