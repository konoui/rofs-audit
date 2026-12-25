package probe

import (
	"reflect"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

// decode copies records into rawEvent, so its layout must match the C struct
// in the compiled objects.
func TestRawEventMatchesObjects(t *testing.T) {
	fields := map[string]string{
		"cgroup": "Cgroup", "dev": "Dev", "syscall": "Syscall", "hook": "Hook",
		"container_root": "ContainerRoot", "components": "Components", "truncated": "Truncated",
		"exe_components": "ExeComponents", "exe_truncated": "ExeTruncated", "pad": "_",
		"comm": "Comm", "parent": "Parent", "arg": "Arg", "base": "Base", "exe": "Exe",
		"first_tgid": "Tgid", "first_tid": "Tid", "id": "ID",
		"cgroup_names": "CgroupNames", "cgroup_truncated": "CgroupTruncated", "cgroup_name": "CgroupName", "hostname": "Hostname",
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

func TestPodLevel(t *testing.T) {
	id := strings.Repeat("0a", 32)
	for _, c := range []struct {
		path  string
		level int
		want  int
		ok    bool
	}{
		{"/kubepods.slice/kubepods-pod1.slice/cri-containerd-" + id + ".scope", 3, 2, true},
		{"/kubepods.slice/kubepods-pod1.slice/cri-containerd-" + id + ".scope/init/x", 5, 2, true},
		{"/ecs/task/" + id, 3, 2, true},
		{"/docker/" + id + "/kubelet/pod1/" + id, 5, 4, true}, // kind
		{".../pod1/" + id, 9, 8, true},
		{"/" + id, 1, 0, false}, // the parent is the whole host
		{"/user.slice/session-1.scope", 2, 0, false},
		{"/", 0, 0, false},
	} {
		if got, ok := podLevel(c.path, c.level); ok != c.ok || ok && got != c.want {
			t.Errorf("podLevel(%q, %d) = %d, %t", c.path, c.level, got, ok)
		}
	}
}
