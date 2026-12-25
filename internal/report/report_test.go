package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/konoui/rofs-audit/internal/probe"
)

type paths map[uint64]string

func (p paths) Path(id uint64) string { return p[id] }

var (
	idA    = strings.Repeat("a", 64)
	idB    = strings.Repeat("b", 64)
	lookup = paths{1: "/docker/" + idA, 2: "/docker/" + idB}
)

func TestFilterKeepsUnresolvedContainers(t *testing.T) {
	r := New(lookup, "aaaa")
	for id := uint64(1); id <= 3; id++ {
		r.Add(probe.Event{Cgroup: id, Operation: "mkdir", Path: "/x"})
	}
	got := r.Entries()
	if len(got) != 2 || got[0].Container != idA || got[1].Container != "cgroup 3" {
		t.Fatalf("unexpected entries: %+v", got)
	}
}

func TestOnlyRuncBeforeEnteringRootIsSetup(t *testing.T) {
	r := New(lookup, "")
	r.Add(probe.Event{Cgroup: 1, Comm: "runc:[2:INIT]"})
	if r.HasViolations() {
		t.Fatal("runc setup counted as a violation")
	}
	r.Add(probe.Event{Cgroup: 1, Comm: "runc:[2:INIT]", ContainerRoot: true})
	if !r.HasViolations() {
		t.Fatal("an operation inside the container was ignored")
	}
}

func TestIncompleteIsNeverClean(t *testing.T) {
	var b bytes.Buffer
	if err := New(lookup, "").WriteText(&b); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(b.String(), "INCOMPLETE") {
		t.Fatalf("got %q", b.String())
	}
}

func TestSameOperationIsListedPerParentWithFirstPID(t *testing.T) {
	r := New(lookup, "")
	for _, e := range []probe.Event{
		{Cgroup: 1, PID: 10, Comm: "mkdir", Parent: "start.sh", Path: "/x"},
		{Cgroup: 1, PID: 11, Comm: "mkdir", Parent: "start.sh", Path: "/x"},
		{Cgroup: 1, PID: 12, Comm: "mkdir", Parent: "cron", Path: "/x"},
	} {
		r.Add(e)
	}
	got := r.Entries()
	if len(got) != 2 || got[0].Parent != "cron" || got[1].PID != 10 || got[1].Count != 2 {
		t.Fatalf("unexpected entries: %+v", got)
	}
}

func TestTextEscapesControlCharacters(t *testing.T) {
	r := New(lookup, "")
	r.Add(probe.Event{Cgroup: 1, Comm: "a\x1b[2J", Executable: "/bin/\u202eb", Parent: "p\tq", Path: "/日本 \"x\"\nCLEAN: \xff"})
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
	r := New(paths{1: "/docker/" + idA, 2: "/system.slice/docker.service"}, "")
	r.Add(probe.Event{Cgroup: 2, Comm: "dockerd", Path: "/etc/hosts"})
	if r.HasViolations() {
		t.Fatal("an operation of the runtime counted as a violation")
	}
	for _, e := range []probe.Event{
		{Cgroup: 1, Path: "/container"},
		{Cgroup: 2, Path: "/root", ContainerRoot: true},
		{Cgroup: 3, Path: "/unknown"},
	} {
		r.Add(e)
	}
	if got := r.Entries(); len(got) != 3 {
		t.Fatalf("unexpected entries: %+v", got)
	}
}
