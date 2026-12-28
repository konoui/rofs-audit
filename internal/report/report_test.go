package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/konoui/rofs-audit/internal/probe"
)

var (
	idA   = strings.Repeat("a", 64)
	idB   = strings.Repeat("b", 64)
	pathA = "/docker/" + idA
	pathB = "/docker/" + idB

	runtime = "/system.slice/docker.service"
)

// counters are the kernel's. Operations that are not in it happened once.
type counters struct {
	counts    map[probe.ID]probe.Counter
	forgotten []probe.ID
}

func (c *counters) Count(id probe.ID) probe.Counter {
	if n, ok := c.counts[id]; ok {
		return n
	}
	return probe.Counter{Total: 1}
}

func (c *counters) Forget(ids []probe.ID) { c.forgotten = append(c.forgotten, ids...) }

func TestFilterKeepsUnresolvedContainers(t *testing.T) {
	r := New("aaaa", &counters{})
	for id, path := range []string{pathA, pathB, "", ".../deep"} {
		r.Add(probe.Event{Cgroup: uint64(id), CgroupPath: path, Hostname: "h", Operation: "mkdir", Path: "/x"})
	}
	got := r.Take(true)
	if len(got) != 3 || got[0].Container != ".../deep" || got[1].Container != idA || got[2].Container != "cgroup 2" {
		t.Fatalf("unexpected entries: %+v", got)
	}
}

func TestOnlySetupIsIgnoredInContainers(t *testing.T) {
	r := New("", &counters{})
	r.Add(probe.Event{CgroupPath: pathA, RuntimePath: runtime})
	if len(r.Take(true)) > 0 || r.HasViolations() {
		t.Fatal("container setup counted as a violation")
	}
	for _, e := range []probe.Event{
		{CgroupPath: pathA, Path: "/root", RuntimePath: runtime, ContainerRoot: true},
		{CgroupPath: pathA, Path: "/nested", RuntimePath: pathA},
		{CgroupPath: pathA, Path: "/unknown", RuntimePath: "..."},
	} {
		r.Add(e)
	}
	if got := r.Take(true); len(got) != 3 {
		t.Fatalf("unexpected entries: %+v", got)
	}
}

func TestIncompleteIsNeverClean(t *testing.T) {
	var b bytes.Buffer
	if err := NewWriter(&b, false).Result(New("", &counters{})); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(b.String(), "INCOMPLETE") {
		t.Fatalf("got %q", b.String())
	}
}

func TestSameOperationIsListedPerParentWithFirstPID(t *testing.T) {
	r := New("", &counters{})
	for i, e := range []probe.Event{
		{CgroupPath: pathA, PID: 10, Comm: "mkdir", Parent: "start.sh", Path: "/x"},
		{CgroupPath: pathA, PID: 11, Comm: "mkdir", Parent: "start.sh", Path: "/x"},
		{CgroupPath: pathA, PID: 12, Comm: "mkdir", Parent: "cron", Path: "/x"},
	} {
		e.ID, e.Hook = probe.ID{uint64(i)}, uint8(i) // two hooks saw the first operation
		r.Add(e)
	}
	r.counters = &counters{counts: map[probe.ID]probe.Counter{{0}: {Total: 3}, {1}: {Total: 2}}}
	got := r.Take(true)
	if len(got) != 2 || got[0].Parent != "cron" || got[1].PID != 10 || got[1].Count != 3 {
		t.Fatalf("unexpected entries: %+v", got)
	}
}

func TestViolationsAreReturnedOnceWhileRunning(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// b is a file that exists, so opening it changes nothing at first.
		a, b := probe.Event{ID: probe.ID{1}, ContainerRoot: true, Path: "/a"}, probe.Event{ID: probe.ID{2}, ContainerRoot: true, Path: "/b"}
		c := &counters{counts: map[probe.ID]probe.Counter{b.ID: {Total: 1, Harmless: 1}}}
		r := New("", c)
		r.Add(a)
		r.Add(b)
		if got := r.Take(false); len(got) != 1 || got[0].Path != "/a" {
			t.Fatalf("got %+v, want only /a", got)
		}
		r.Add(a) // again, as if its counter had been removed
		c.counts[b.ID] = probe.Counter{Total: 2, Harmless: 1}
		if got := r.Take(false); len(got) != 1 || got[0].Path != "/b" {
			t.Fatalf("got %+v, want only /b", got)
		}
		if got := r.Take(true); len(got) != 0 || !r.HasViolations() {
			t.Fatalf("returned again: %+v", got)
		}
	})
}

func TestOldestCountersAreForgotten(t *testing.T) {
	c := &counters{}
	r := New("", c)
	add := func(from, to int) {
		for i := from; i < to; i++ {
			r.Add(probe.Event{ID: probe.ID{uint64(i)}, ContainerRoot: true, Path: "/a"})
		}
	}
	add(0, 10)
	r.Take(true)
	add(10, maxDecided)
	if r.Take(true); len(c.forgotten) != 0 {
		t.Fatalf("%d forgotten although there is room", len(c.forgotten))
	}
	add(maxDecided, 2*maxDecided)
	r.Take(true)
	if len(c.forgotten) != maxDecided {
		t.Fatalf("%d forgotten, want %d", len(c.forgotten), maxDecided)
	}
	for _, id := range c.forgotten {
		if id[0] >= maxDecided {
			t.Fatalf("%d was forgotten before an older one", id[0])
		}
	}
}

func TestOperationsInProgress(t *testing.T) {
	for name, violations := range map[string]uint64{"harmless": 0, "one violation": 1} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				id := probe.ID{1}
				// Four of them are always in progress, and 100 finish per second.
				c := &counters{counts: map[probe.ID]probe.Counter{id: {Total: violations + 4}}}
				r := New("", c)
				r.Add(probe.Event{ID: id, ContainerRoot: true, Path: "/a"})
				time.AfterFunc(settleTime/2, func() { c.counts[id] = probe.Counter{Total: violations + 104, Harmless: 100} })
				if got := r.Take(false); len(got) != 0 {
					t.Errorf("while running: %+v", got)
				}
				c.counts[id] = probe.Counter{Total: violations + 104, Harmless: 104}
				if got := r.Take(true); len(got) != int(violations) {
					t.Errorf("at the end: %+v", got)
				}
			})
		})
	}
}

func TestManyNamesAreFolded(t *testing.T) {
	r := New("", &counters{})
	add := func(path string) {
		r.Add(probe.Event{ID: probe.ID{uint64(len(path)), uint64(r.added)}, CgroupPath: pathA, Hostname: "h", Operation: "openat", Path: path})
	}
	add("/etc/first")
	for i := range 3 * maxNames {
		add(fmt.Sprintf("/tmp/%d/x", i))
	}
	add("/etc/last")
	got := r.Take(true)
	if len(got) != maxNames+3 {
		t.Fatalf("%d entries", len(got))
	}
	i := slices.IndexFunc(got, func(e Entry) bool { return e.Path == "/tmp/*" })
	if i < 0 || got[i].Count != 2*maxNames {
		t.Fatalf("the other names are missing: %+v", got)
	}
	want := []Directories{{Container: idA, Hostname: "h", Paths: []string{"/etc", "/tmp"}}}
	if d := r.Directories(); fmt.Sprint(d) != fmt.Sprint(want) {
		t.Errorf("got %v, want %v", d, want)
	}
}

func TestFold(t *testing.T) {
	n := &names{}
	for i := range maxNames {
		n.fold(fmt.Sprintf("/a/b/%d", i))
	}
	for path, want := range map[string]string{
		"/a/b/0": "/a/b/0", "/a/b/new": "/a/b/*", "/a/b/new/c": "/a/b/*", "/a/b/0/c": "/a/b/0/c",
		"/a/b": "/a/b", "/a/c": "/a/c", "/": "/", "": "", ".../x": ".../x",
	} {
		// "new" folds the directory, so each path needs its own copy.
		c := &names{below: map[string]*names{"/a": {below: map[string]*names{"/b": {below: n.below["/a"].below["/b"].below}}}}}
		if got := c.fold(path); got != want {
			t.Errorf("%q: got %q, want %q", path, got, want)
		}
	}
}

func TestFoldNestedDirectories(t *testing.T) {
	n := &names{}
	got := map[string]bool{}
	for i := range 100_000 {
		got[n.fold(fmt.Sprintf("/cache/%x/%02x/%d", i%16, i/16%256, i))] = true
	}
	if !got["/cache/*"] || len(got) > maxBelow+1 {
		t.Errorf("%d paths, /cache/*: %t", len(got), got["/cache/*"])
	}
	for path, want := range map[string]string{"/cache/0/00/0": "/cache/*", "/cache": "/cache", "/etc/x": "/etc/x"} {
		if got := n.fold(path); got != want {
			t.Errorf("%q: got %q, want %q", path, got, want)
		}
	}
}

func TestJSONIsOneObjectPerLine(t *testing.T) {
	r := New("", &counters{})
	r.Complete = true
	r.Add(probe.Event{CgroupPath: pathA, Hostname: "h", Path: "/etc/a"})
	r.Add(probe.Event{CgroupPath: pathA, Hostname: "h", Path: "/etc/b\n"})
	var b bytes.Buffer
	w := NewWriter(&b, true)
	if err := w.Entries(r.Take(true)); err != nil {
		t.Fatal(err)
	}
	if err := w.Result(r); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("got %q", b.String())
	}
	var last struct{ Verdict string }
	if err := json.Unmarshal([]byte(lines[2]), &last); err != nil || last.Verdict != "violations" {
		t.Errorf("last line %q: %v", lines[2], err)
	}
}

func TestHarmlessOperationsAreLeftOut(t *testing.T) {
	r := New("", &counters{counts: map[probe.ID]probe.Counter{{1}: {Total: 2, Harmless: 2}}})
	r.Add(probe.Event{ID: probe.ID{1}, ContainerRoot: true, Path: "/a"})
	r.Add(probe.Event{ID: probe.ID{2}, ContainerRoot: true, Path: "/b"})
	if got := r.Take(true); len(got) != 1 || got[0].Path != "/b" {
		t.Errorf("got %+v, want only /b", got)
	}
}

func TestTextEscapesControlCharacters(t *testing.T) {
	r := New("", &counters{})
	r.Add(probe.Event{CgroupPath: pathA, Comm: "a\x1b[2J", Executable: "/bin/\u202eb", Parent: "p\tq", Path: "/日本 \"x\"\nCLEAN: \xff"})
	var b bytes.Buffer
	if err := NewWriter(&b, false).Entries(r.Take(true)); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`a\x1b[2J`, `/bin/\u202eb`, `p\tq`, `/日本 "x"\nCLEAN: \xff`} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("%q is missing in %q", want, b.String())
		}
	}
}

func TestOnlyKnownHostProcessesAreIgnored(t *testing.T) {
	r := New("", &counters{})
	r.Add(probe.Event{CgroupPath: runtime, Comm: "dockerd", Path: "/etc/hosts"})
	if len(r.Take(true)) > 0 || r.HasViolations() {
		t.Fatal("an operation of the runtime counted as a violation")
	}
	for _, e := range []probe.Event{
		{CgroupPath: pathA, Path: "/container"},
		{CgroupPath: runtime, Path: "/root", ContainerRoot: true},
		{Path: "/unknown"},
		{CgroupPath: ".../deep", Path: "/unknown"},
	} {
		r.Add(e)
	}
	if got := r.Take(true); len(got) != 4 {
		t.Fatalf("unexpected entries: %+v", got)
	}
}

func TestSawContainerThatOnlyStarted(t *testing.T) {
	for filter, want := range map[string]bool{"": true, "aaaa": true, "bbbb": false} {
		r := New(filter, &counters{})
		if r.SawContainer() {
			t.Errorf("%q: found a container without any event", filter)
		}
		r.Add(probe.Event{CgroupPath: runtime})
		r.Add(probe.Event{CgroupPath: pathA, Hostname: "h", RuntimePath: runtime})
		if r.SawContainer() != want {
			t.Errorf("%q: got %t", filter, !want)
		}
	}
}

func TestFilterMatchesAnyHostnameOfContainer(t *testing.T) {
	r := New("web-", &counters{})
	r.Add(probe.Event{CgroupPath: pathA, Hostname: "renamed", Path: "/early"})
	r.Add(probe.Event{CgroupPath: pathA, Hostname: "web-1", Path: "/x"})
	r.Add(probe.Event{CgroupPath: pathA, Hostname: "renamed", Path: "/late"})
	r.Add(probe.Event{CgroupPath: pathB, Hostname: "db-1", Path: "/x"})
	r.Add(probe.Event{CgroupPath: "/docker/" + strings.Repeat("c", 64), Path: "/unknown-hostname"})
	got := r.Take(true)
	if len(got) != 4 {
		t.Fatalf("unexpected entries: %+v", got)
	}
	for _, e := range got {
		if e.Container == idB {
			t.Errorf("another container was reported: %+v", e)
		}
	}
}

func TestOnlyOtherContainersIsClean(t *testing.T) {
	r := New("web-", &counters{})
	r.Add(probe.Event{CgroupPath: pathB, Hostname: "db-1", Path: "/x"})
	if len(r.Take(true)) > 0 || r.HasViolations() || r.SawContainer() {
		t.Error("another container was counted")
	}
}
