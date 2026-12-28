// Package report groups recorded operations by container and path.
package report

import (
	"cmp"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/konoui/rofs-audit/internal/cgroup"
	"github.com/konoui/rofs-audit/internal/probe"
)

// Entry is one kind of operation on one path.
type Entry struct {
	Container  string `json:"container"` // container ID, or the cgroup if there is none
	Hostname   string `json:"hostname"`  // of the container; in Kubernetes usually the pod name
	PID        uint32 `json:"first_pid"` // host PID of the first process that did this
	Process    string `json:"process"`   // thread name
	Executable string `json:"executable"`
	Parent     string `json:"parent"` // process name of the parent
	Operation  string `json:"operation"`
	Path       string `json:"path"`  // empty if it could not be determined; may end in "/*"
	Count      uint64 `json:"count"` // until the entry was returned
}

// Directories are the directories of a container with violations. Those below
// another one are left out.
type Directories struct {
	Container string   `json:"container"`
	Hostname  string   `json:"hostname"`
	Paths     []string `json:"paths"`
}

type key struct{ container, hostname, process, executable, parent, operation, path string }

type group struct {
	pid   uint32
	open  map[probe.ID]uint8 // operations that are not known to be violations, and their hooks
	count uint64             // not zero if this is a violation
	taken bool               // Take has returned it
}

// container is what a cgroup is called in the report. If the cgroup is known
// but not a container's, host is set; if it is unknown, only name is.
type container struct {
	id, name string
	host     bool
}

// Report collects events. Its methods can be called from several goroutines.
// Complete must be set by the caller once it knows that no event was lost.
type Report struct {
	Complete bool
	filter   string
	counters Counters

	mu         sync.Mutex
	saw        bool                 // something happened in a container that matches filter
	containers map[string]container // by cgroup, because containerOf is slow
	matched    map[string]bool      // names of the containers to report
	names      map[string]*names
	groups     map[key]*group
	decided    []probe.ID // operations whose counters are not needed any more, oldest first
	added      int        // events since the last call of Take
	ignored    int        // operations by the runtime and other host processes
	taken      int
}

// Counters has the kernel's counter of each operation. *probe.Probe is one.
type Counters interface {
	Count(probe.ID) probe.Counter
	Forget([]probe.ID)
}

// New returns an empty report. With filter, containers are left out if neither
// their ID nor their hostname contains it.
func New(filter string, counters Counters) *Report {
	return &Report{
		filter:     filter,
		counters:   counters,
		containers: map[string]container{},
		matched:    map[string]bool{},
		names:      map[string]*names{},
		groups:     map[key]*group{},
	}
}

// Add records one event.
func (r *Report) Add(e probe.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.containers[e.CgroupPath]
	if !ok {
		c = containerOf(e)
		if e.CgroupPath != "" {
			r.containers[e.CgroupPath] = c
		}
	}
	// A container is only left out if it certainly is another one. A process can
	// change its hostname, so one match counts for the whole container.
	if c.id == "" || e.Hostname == "" || strings.Contains(c.id, r.filter) || strings.Contains(e.Hostname, r.filter) {
		r.matched[c.name] = true
		r.saw = r.saw || c.id != ""
	}
	if ignored(e, c) {
		r.ignored++
		return
	}
	r.added++
	if r.names[c.name] == nil {
		r.names[c.name] = &names{}
	}
	k := key{c.name, e.Hostname, e.Comm, e.Executable, e.Parent, e.Operation, r.names[c.name].fold(e.Path)}
	g := r.groups[k]
	if g == nil {
		g = &group{pid: e.PID}
		r.groups[k] = g
	}
	if g.count == 0 {
		if g.open == nil {
			g.open = map[probe.ID]uint8{}
		}
		g.open[e.ID] = e.Hook
		return
	}
	r.decided = append(r.decided, e.ID)
	if len(r.decided) >= maxDecided+1000 {
		r.counters.Forget(r.excess())
	}
}

// maxDecided is half of the kernel's table of counters, which must not fill up. The oldest
// ones are removed. If one of these operations happens again, there is another event, so
// removing them earlier would make an application that repeats them fill the event buffer.
const maxDecided = 1 << 16

func (r *Report) excess() []probe.ID {
	n := max(0, len(r.decided)-maxDecided)
	ids := r.decided[:n]
	r.decided = r.decided[n:]
	return ids
}

// Ignored reports whether e is left out of the violations, because the container
// runtime did it to prepare a container, or a process outside of containers.
func Ignored(e probe.Event) bool { return ignored(e, containerOf(e)) }

func ignored(e probe.Event, c container) bool {
	return !e.ContainerRoot && (c.host || cgroup.Outside(e.RuntimePath, e.CgroupPath))
}

func containerOf(e probe.Event) container {
	id := cgroup.ContainerID(e.CgroupPath)
	return container{
		id:   id,
		name: cmp.Or(id, e.CgroupPath, fmt.Sprintf("cgroup %d", e.Cgroup)),
		host: id == "" && strings.HasPrefix(e.CgroupPath, "/"),
	}
}

// SawContainer reports whether anything was recorded in a container that
// matches the filter. This includes the runtime starting it.
func (r *Report) SawContainer() bool { return r.saw }

// Added returns the number of events since the last call of Take.
func (r *Report) Added() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.added
}

// settleTime is longer than the kernel takes from counting an operation to finding out
// that a read-only mount would not have changed it.
const settleTime = time.Second

type operation struct {
	group   *group
	id      probe.ID
	hook    uint8
	counter probe.Counter
}

// Take returns the violations that it has not returned before, in a stable order.
// With final, the audit must have stopped. Otherwise it takes settleTime.
func (r *Report) Take(final bool) []Entry {
	// Add must not wait for the kernel meanwhile: the event buffer only has room for a few
	// thousand events, which can be less than 0.1 seconds.
	r.mu.Lock()
	r.added = 0
	var operations []operation
	for _, g := range r.groups {
		for id, hook := range g.open {
			operations = append(operations, operation{group: g, id: id, hook: hook})
		}
		g.open = nil
	}
	r.mu.Unlock()

	for i := range operations {
		operations[i].counter = r.counters.Count(operations[i].id)
	}
	if !final && len(operations) > 0 {
		// The counters include operations in progress, which can turn out to be harmless.
		// After settleTime, all of these are counted as harmless. Later ones are, too, so
		// this can hide a violation, but not invent one. A hidden one is found next time,
		// or at the end.
		time.Sleep(settleTime)
		for i := range operations {
			operations[i].counter.Harmless = r.counters.Count(operations[i].id).Harmless
		}
	}
	// The hooks overlap for some operations, so the count is that of one hook, not the sum.
	counts := map[*group]map[uint8]uint64{}
	for _, o := range operations {
		if n := o.counter.Refused(); n > 0 {
			if counts[o.group] == nil {
				counts[o.group] = map[uint8]uint64{}
			}
			counts[o.group][o.hook] += n
		}
	}

	var excess []probe.ID
	defer func() { r.counters.Forget(excess) }() // after unlocking
	r.mu.Lock()
	defer r.mu.Unlock()
	for g, byHook := range counts {
		for _, n := range byHook {
			g.count = max(g.count, n)
		}
		r.decided = slices.AppendSeq(r.decided, maps.Keys(g.open)) // added meanwhile
		g.open = nil
	}
	for _, o := range operations {
		if o.group.count > 0 {
			r.decided = append(r.decided, o.id)
			continue
		}
		if o.group.open == nil {
			o.group.open = map[probe.ID]uint8{}
		}
		o.group.open[o.id] = o.hook
	}
	excess = r.excess()
	var out []Entry
	for k, g := range r.groups {
		if g.count > 0 && !g.taken && r.matched[k.container] {
			g.taken = true
			out = append(out, Entry{k.container, k.hostname, g.pid, k.process, k.executable, k.parent, k.operation, k.path, g.count})
		}
	}
	r.taken += len(out)
	slices.SortFunc(out, func(a, b Entry) int {
		return cmp.Or(
			strings.Compare(a.Container, b.Container), strings.Compare(a.Hostname, b.Hostname), strings.Compare(a.Path, b.Path),
			strings.Compare(a.Operation, b.Operation), strings.Compare(a.Process, b.Process),
			strings.Compare(a.Executable, b.Executable), strings.Compare(a.Parent, b.Parent))
	})
	return out
}

// HasViolations reports whether Take has returned anything.
func (r *Report) HasViolations() bool { return r.taken > 0 }

// Directories returns where the violations are that Take has returned.
func (r *Report) Directories() []Directories {
	type owner struct{ container, hostname string }
	found := map[owner]map[string]bool{}
	for k, g := range r.groups {
		if !g.taken || k.path == "" {
			continue
		}
		o := owner{k.container, k.hostname}
		if found[o] == nil {
			found[o] = map[string]bool{}
		}
		found[o][path.Dir(k.path)] = true
	}
	out := []Directories{}
	for o, paths := range found {
		d := Directories{Container: o.container, Hostname: o.hostname}
		for _, p := range slices.Sorted(maps.Keys(paths)) {
			if !hasParent(paths, p) {
				d.Paths = append(d.Paths, p)
			}
		}
		out = append(out, d)
	}
	slices.SortFunc(out, func(a, b Directories) int {
		return cmp.Or(strings.Compare(a.Container, b.Container), strings.Compare(a.Hostname, b.Hostname))
	})
	return out
}

// hasParent reports whether a directory above p is in paths. The root directory
// does not count, because everything is below it.
func hasParent(paths map[string]bool, p string) bool {
	for p = path.Dir(p); p != "/" && p != "."; p = path.Dir(p) {
		if paths[p] {
			return true
		}
	}
	return false
}

// verdict returns the result as a keyword and as a sentence.
func (r *Report) verdict() (name, message string) {
	switch {
	case !r.Complete:
		return "incomplete", "INCOMPLETE: some operations were not recorded."
	case r.HasViolations():
		return "violations", "VIOLATIONS: the operations above would fail on a read-only root filesystem. Check whether the application can do without them, or give them a writable volume."
	}
	return "clean", "CLEAN: nothing that ran during this audit would have failed with EROFS."
}
