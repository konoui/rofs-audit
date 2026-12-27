package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/konoui/rofs-audit/internal/probe"
)

var (
	idA   = strings.Repeat("a", 64)
	idB   = strings.Repeat("b", 64)
	pathA = "/docker/" + idA
	pathB = "/docker/" + idB

	runtime = "/system.slice/docker.service"
)

func TestFilterKeepsUnresolvedContainers(t *testing.T) {
	r := New("aaaa")
	for id, path := range []string{pathA, pathB, "", ".../deep"} {
		r.Add(probe.Event{Cgroup: uint64(id), CgroupPath: path, Hostname: "h", Operation: "mkdir", Path: "/x"})
	}
	got := r.Entries()
	if len(got) != 3 || got[0].Container != ".../deep" || got[1].Container != idA || got[2].Container != "cgroup 2" {
		t.Fatalf("unexpected entries: %+v", got)
	}
}

func TestOnlySetupIsIgnoredInContainers(t *testing.T) {
	r := New("")
	r.Add(probe.Event{CgroupPath: pathA, RuntimePath: runtime})
	if r.HasViolations() {
		t.Fatal("container setup counted as a violation")
	}
	for _, e := range []probe.Event{
		{CgroupPath: pathA, Path: "/root", RuntimePath: runtime, ContainerRoot: true},
		{CgroupPath: pathA, Path: "/nested", RuntimePath: pathA},
		{CgroupPath: pathA, Path: "/unknown", RuntimePath: "..."},
	} {
		r.Add(e)
	}
	if got := r.Entries(); len(got) != 3 {
		t.Fatalf("unexpected entries: %+v", got)
	}
}

func TestIncompleteIsNeverClean(t *testing.T) {
	var b bytes.Buffer
	if err := New("").WriteText(&b); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(b.String(), "INCOMPLETE") {
		t.Fatalf("got %q", b.String())
	}
}

func TestSameOperationIsListedPerParentWithFirstPID(t *testing.T) {
	r := New("")
	for _, e := range []probe.Event{
		{CgroupPath: pathA, PID: 10, Comm: "mkdir", Parent: "start.sh", Path: "/x"},
		{CgroupPath: pathA, PID: 11, Comm: "mkdir", Parent: "start.sh", Path: "/x"},
		{CgroupPath: pathA, PID: 12, Comm: "mkdir", Parent: "cron", Path: "/x"},
	} {
		r.Add(e)
	}
	got := r.Entries()
	if len(got) != 2 || got[0].Parent != "cron" || got[1].PID != 10 || got[1].Count != 2 {
		t.Fatalf("unexpected entries: %+v", got)
	}
}

func TestHarmlessOperationsAreLeftOut(t *testing.T) {
	r := New("")
	r.Complete = true
	r.Add(probe.Event{ID: probe.ID{1}, ContainerRoot: true, Path: "/a"})
	r.Add(probe.Event{ID: probe.ID{2}, ContainerRoot: true, Path: "/b"})
	r.Count(func(id probe.ID) uint64 { return id[0] - 1 })
	if got := r.Entries(); len(got) != 1 || got[0].Path != "/b" {
		t.Errorf("got %+v, want only /b", got)
	}
}

func TestTextEscapesControlCharacters(t *testing.T) {
	r := New("")
	r.Add(probe.Event{CgroupPath: pathA, Comm: "a\x1b[2J", Executable: "/bin/\u202eb", Parent: "p\tq", Path: "/日本 \"x\"\nCLEAN: \xff"})
	var b bytes.Buffer
	if err := r.WriteText(&b); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`a\x1b[2J`, `/bin/\u202eb`, `p\tq`, `/日本 "x"\nCLEAN: \xff`} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("%q is missing in %q", want, b.String())
		}
	}
}

func TestOnlyKnownHostProcessesAreIgnored(t *testing.T) {
	r := New("")
	r.Add(probe.Event{CgroupPath: runtime, Comm: "dockerd", Path: "/etc/hosts"})
	if r.HasViolations() {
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
	if got := r.Entries(); len(got) != 4 {
		t.Fatalf("unexpected entries: %+v", got)
	}
}

func TestSawContainerThatOnlyStarted(t *testing.T) {
	for filter, want := range map[string]bool{"": true, "aaaa": true, "bbbb": false} {
		r := New(filter)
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
	r := New("web-")
	r.Add(probe.Event{CgroupPath: pathA, Hostname: "renamed", Path: "/early"})
	r.Add(probe.Event{CgroupPath: pathA, Hostname: "web-1", Path: "/x"})
	r.Add(probe.Event{CgroupPath: pathA, Hostname: "renamed", Path: "/late"})
	r.Add(probe.Event{CgroupPath: pathB, Hostname: "db-1", Path: "/x"})
	r.Add(probe.Event{CgroupPath: "/docker/" + strings.Repeat("c", 64), Path: "/unknown-hostname"})
	got := r.Entries()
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
	r := New("web-")
	r.Add(probe.Event{CgroupPath: pathB, Hostname: "db-1", Path: "/x"})
	if r.HasViolations() || r.SawContainer() {
		t.Error("another container was counted")
	}
}
