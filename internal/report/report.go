// Package report groups recorded operations by container and path.
package report

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"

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
	Path       string `json:"path"` // empty if it could not be determined
	Count      uint64 `json:"count"`
}

type key struct{ container, hostname, process, executable, parent, operation, path string }

type group struct {
	pid   uint32
	count uint64
	ids   []probe.ID
}

// container is what a cgroup is called in the report. If the cgroup is known
// but not a container's, host is set; if it is unknown, only name is.
type container struct {
	id, name string
	host     bool
}

// Report collects events. Complete must be set by the caller once it knows
// that no event was lost.
type Report struct {
	Complete bool
	filter   string
	saw      bool            // something happened in a container that matches filter
	matched  map[string]bool // names of the containers to report
	groups   map[key]*group
	ignored  int // operations by the runtime and other host processes
}

// New returns an empty report. With filter, containers are left out if neither
// their ID nor their hostname contains it.
func New(filter string) *Report {
	return &Report{filter: filter, matched: map[string]bool{}, groups: map[key]*group{}}
}

// Add records one event.
func (r *Report) Add(e probe.Event) {
	c := containerOf(e)
	// A container is only left out if it certainly is another one. A process can
	// change its hostname, so one match counts for the whole container.
	if c.id == "" || e.Hostname == "" || strings.Contains(c.id, r.filter) || strings.Contains(e.Hostname, r.filter) {
		r.matched[c.name] = true
		r.saw = r.saw || c.id != ""
	}
	if Ignored(e) {
		r.ignored++
		return
	}
	k := key{c.name, e.Hostname, e.Comm, e.Executable, e.Parent, e.Operation, e.Path}
	g := r.groups[k]
	if g == nil {
		g = &group{pid: e.PID}
		r.groups[k] = g
	}
	g.count++
	// The same ID comes again if the kernel's table of counters is full.
	if !slices.Contains(g.ids, e.ID) {
		g.ids = append(g.ids, e.ID)
	}
}

// Ignored reports whether e is left out of the violations, because the container
// runtime or another process outside of containers did it.
func Ignored(e probe.Event) bool {
	return isRuntimeSetup(e) || containerOf(e).host && !e.ContainerRoot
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
// matches the filter. This includes runc starting it.
func (r *Report) SawContainer() bool { return r.saw }

// Count fills in how often each operation happened. The hooks overlap for
// some operations, so this is the highest count of one hook, not the sum.
func (r *Report) Count(count func(probe.ID) uint64) {
	for _, g := range r.groups {
		g.count = 0
		for _, id := range g.ids {
			g.count = max(g.count, count(id))
		}
	}
}

// isRuntimeSetup matches runc preparing a root filesystem before it enters it.
// A container with a read-only root goes through the same steps, before the
// remount.
func isRuntimeSetup(e probe.Event) bool {
	return !e.ContainerRoot && strings.HasPrefix(e.Comm, "runc:[")
}

// HasViolations reports whether anything would have failed.
func (r *Report) HasViolations() bool { return len(r.Entries()) > 0 }

// Entries returns the violations in a stable order.
func (r *Report) Entries() []Entry {
	out := make([]Entry, 0, len(r.groups))
	for k, g := range r.groups {
		if r.matched[k.container] {
			out = append(out, Entry{k.container, k.hostname, g.pid, k.process, k.executable, k.parent, k.operation, k.path, g.count})
		}
	}
	slices.SortFunc(out, func(a, b Entry) int {
		return cmp.Or(
			strings.Compare(a.Container, b.Container), strings.Compare(a.Hostname, b.Hostname), strings.Compare(a.Path, b.Path),
			strings.Compare(a.Operation, b.Operation), strings.Compare(a.Process, b.Process),
			strings.Compare(a.Executable, b.Executable), strings.Compare(a.Parent, b.Parent))
	})
	return out
}

// verdict returns the result as a keyword and as a sentence.
func (r *Report) verdict() (name, message string) {
	switch {
	case !r.Complete:
		return "incomplete", "INCOMPLETE: some operations were not recorded."
	case r.HasViolations():
		return "violations", "VIOLATIONS: the operations above need a writable volume or a change before the root filesystem is made read-only."
	}
	return "clean", "CLEAN: nothing that ran during this audit would have failed with EROFS."
}

// WriteJSON writes the report for other programs.
func (r *Report) WriteJSON(w io.Writer) error {
	verdict, _ := r.verdict()
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(struct {
		Verdict    string  `json:"verdict"`
		Ignored    int     `json:"ignored_outside_containers"`
		Violations []Entry `json:"violations"`
	}{verdict, r.ignored, r.Entries()})
}

// WriteText writes the report for people.
func (r *Report) WriteText(w io.Writer) error {
	if entries := r.Entries(); len(entries) > 0 {
		t := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(t, "CONTAINER\tHOSTNAME\tPID\tPROCESS\tEXECUTABLE\tPARENT\tOPERATION\tPATH\tCOUNT")
		for _, e := range entries {
			fmt.Fprintf(t, "%s\t%s\t%d\t%s\t%s\t%s\t%s\t%s\t%d\n",
				printable(short(e.Container)), orUnknown(e.Hostname), e.PID,
				printable(e.Process), orUnknown(e.Executable), printable(e.Parent),
				e.Operation, orUnknown(e.Path), e.Count)
		}
		if err := t.Flush(); err != nil {
			return err
		}
		fmt.Fprintln(w)
	}
	if r.ignored > 0 {
		fmt.Fprintf(w, "Ignored %d operations by the container runtime and other processes outside of containers.\n", r.ignored)
	}
	_, message := r.verdict()
	_, err := fmt.Fprintln(w, message)
	return err
}

// printable escapes control characters. Containers choose these names, so they
// must not be able to forge lines or send commands to the reader's terminal.
func printable(s string) string {
	q := strconv.Quote(s)
	return strings.ReplaceAll(q[1:len(q)-1], `\"`, `"`)
}

func orUnknown(s string) string { return printable(cmp.Or(s, "(unknown)")) }

func short(id string) string {
	if cgroup.ContainerID(id) == id && len(id) == 64 {
		return id[:12]
	}
	return id
}
