package probe

import (
	"reflect"
	"slices"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

// decode copies records into rawEvent, so its layout must match the C struct
// in the compiled objects.
func TestRawEventMatchesObjects(t *testing.T) {
	fields := map[string]string{
		"cgroup": "Cgroup", "runtime": "Runtime", "dev": "Dev", "syscall": "Syscall", "hook": "Hook",
		"container_root": "ContainerRoot", "components": "Components", "truncated": "Truncated",
		"exe_components": "ExeComponents", "exe_truncated": "ExeTruncated", "pad": "_",
		"comm": "Comm", "parent": "Parent", "arg": "Arg", "base": "Base", "exe": "Exe",
		"first_tgid": "Tgid", "first_tid": "Tid", "id": "ID",
		"cgroup_path": "CgroupPath", "runtime_path": "RuntimePath", "hostname": "Hostname",
	}
	raw := reflect.TypeFor[rawEvent]()
	for _, name := range []string{"audit_amd64.o", "audit_arm64.o"} {
		spec, err := ebpf.LoadCollectionSpec(name)
		if err != nil {
			t.Fatal(err)
		}
		var event *btf.Struct
		if err := spec.Types.TypeByName("event", &event); err != nil {
			t.Fatal(err)
		}
		if uintptr(event.Size) != raw.Size() {
			t.Errorf("%s: event has %d bytes, rawEvent %d", name, event.Size, raw.Size())
		}
		for _, m := range event.Members {
			f, ok := raw.FieldByName(fields[m.Name])
			if !ok {
				t.Errorf("%s: %s is missing in rawEvent", name, m.Name)
				continue
			}
			size, err := btf.Sizeof(m.Type)
			if err != nil {
				t.Fatal(err)
			}
			if uintptr(m.Offset.Bytes()) != f.Offset || uintptr(size) != f.Type.Size() {
				t.Errorf("%s: %s does not match rawEvent.%s", name, m.Name, f.Name)
			}
		}
	}
}

func TestEveryTracingProgramIsAttached(t *testing.T) {
	for name, missing := range map[string][]string{"audit_amd64.o": nil, "audit_arm64.o": {"mkdir_done"}} {
		spec, err := ebpf.LoadCollectionSpec(name)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, p := range spec.Programs {
			if p.Type == ebpf.Tracing {
				got = append(got, p.Name)
			}
		}
		want := slices.DeleteFunc(slices.Concat(settlers, hooks), func(n string) bool { return slices.Contains(missing, n) })
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s has the programs %v, attached are %v", name, got, want)
		}
	}
}
