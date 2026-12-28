package probe

import (
	"reflect"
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

func TestBuiltWithGCC(t *testing.T) {
	for version, want := range map[string]bool{
		"Linux version 6.12.120-145.220.amzn2023.x86_64 (mockbuild@ip-10-0-107-243) (gcc (GCC) 11.5.0 20240719 (Red Hat 11.5.0-5), GNU ld version 2.41-50.amzn2023) #1 SMP": true,
		"Linux version 6.8.0-1 (buildd@lcy02) (x86_64-linux-gnu-gcc-13 (Ubuntu 13.2.0-23ubuntu4) 13.2.0, GNU ld (GNU Binutils for Ubuntu) 2.42) #1-Ubuntu SMP":              true,
		"Linux version 6.9.0 (user@gcc) (clang version 18.1.8, LLD 18.1.8) #1 SMP":                                                                                          false,
		"Linux version 6.9.0": false,
	} {
		if got := builtWithGCC(version); got != want {
			t.Errorf("%s: %t", version, got)
		}
	}
}
