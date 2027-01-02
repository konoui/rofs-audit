// Package probe loads the eBPF program and turns its records into events.
package probe

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"github.com/konoui/rofs-audit/internal/cgroup"
)

// ErrLTO means the kernel was built with link-time optimization, so a hooked
// function may have been copied into its callers and calls could be missed.
var ErrLTO = errors.New("kernel was built with LTO: hooks could miss calls")

// Sizes of the path components in rawEvent.
const (
	nameLen       = 64
	cgroupNameLen = 128
)

type rawCgroupPath struct {
	Used      uint32
	Truncated uint32
	Name      [8 * cgroupNameLen]byte
}

// rawEvent mirrors struct event in bpf/audit.bpf.c. Both supported
// architectures are little-endian, so records are copied into it as they are.
type rawEvent struct {
	Cgroup        uint64
	Runtime       uint64
	Dev           uint32
	Syscall       int32
	Hook          uint8
	ContainerRoot uint8
	Components    uint8
	Truncated     uint8
	ExeComponents uint8
	ExeTruncated  uint8
	_             [2]byte
	Comm          [16]byte
	Parent        [16]byte
	Arg           [256]byte
	Base          [16 * nameLen]byte
	Exe           [16 * nameLen]byte
	Tgid, Tid     uint32
	ID            ID
	CgroupPath    rawCgroupPath
	RuntimePath   rawCgroupPath
	Hostname      [72]byte
}

// ID identifies an operation, however often it is repeated.
type ID [2]uint64

// Event is an operation that a read-only mount may refuse. There is one for each ID, and
// another one after Forget. Probe.Count tells how often it would have been refused.
type Event struct {
	ID            ID
	Hook          uint8 // which hook recorded it; several can record the same operation
	Cgroup        uint64
	CgroupPath    string // starts with "..." instead of "/" if the beginning is unknown
	RuntimePath   string // cgroup of the container runtime if the process may be preparing a container, otherwise "..."
	Hostname      string // of the process; in Kubernetes usually the pod name
	PID, TID      uint32 // of the first occurrence, as seen by the host
	Operation     string // "open", "mkdirat", ...
	Comm          string // thread name
	Executable    string // empty for kernel threads
	Parent        string // process name of the parent
	Path          string // best effort; empty when it could not be determined
	ContainerRoot bool   // the process runs with this overlayfs as its root
}

// Probe is a running audit.
type Probe struct {
	coll   *ebpf.Collection
	hooks  []*ebpf.Program // no call of these may be skipped
	links  []link.Link
	reader *ringbuf.Reader
	record ringbuf.Record // reused by Drain

	// OwnRootAudited tells whether the audit covers the root filesystem of the
	// calling process, as it does in a container.
	OwnRootAudited bool
}

// Start checks the kernel, loads the programs and attaches every hook. It
// fails if any of this is not possible, except for the hooks at filename_create().
//
// With ownPodOnly, it only records operations in the pod or ECS task that the
// calling process belongs to.
func Start(ownPodOnly bool) (*Probe, error) {
	// Only needed before Linux 5.11. If it matters, loading fails below.
	memlockErr := rlimit.RemoveMemlock()
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	if err != nil {
		return nil, fmt.Errorf("read the embedded eBPF object: %w", err)
	}
	version, err := os.ReadFile("/proc/version")
	if err != nil {
		return nil, err
	}
	if builtWithGCC(string(version)) {
		// Then the kernel configuration does not matter, so it need not be readable.
		delete(spec.Programs, "lto_none")
		delete(spec.Maps, ".kconfig")
	}
	if !hookable(spec.Programs["create_start"]) {
		// Without these two, more is reported than necessary, but nothing is missed.
		delete(spec.Programs, "create_start")
		delete(spec.Programs, "create_done")
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		if strings.Contains(err.Error(), "kconfig") {
			return nil, fmt.Errorf("cannot confirm that the kernel was built without LTO; "+
				"mount the host's /boot read-only if /proc/config.gz does not exist: %w", err)
		}
		return nil, fmt.Errorf("load eBPF programs (this needs root or CAP_BPF and CAP_PERFMON): %w",
			errors.Join(err, memlockErr))
	}
	p := &Probe{coll: coll}
	for name, program := range spec.Programs {
		if program.AttachType == ebpf.AttachTraceFEntry { // skipping one of the others only leads to an extra report
			p.hooks = append(p.hooks, coll.Programs[name])
		}
	}
	if err := p.attach(ownPodOnly); err != nil {
		p.Close()
		return nil, err
	}
	return p, nil
}

// builtWithGCC tells from /proc/version whether GCC built the kernel. Linux only supports
// LTO with Clang.
func builtWithGCC(version string) bool {
	return strings.Contains(version, "gcc") && !strings.Contains(version, "clang")
}

// hookable reports whether the kernel has the function that program attaches to. This
// depends on the compiler if the function is only used in its own source file.
func hookable(program *ebpf.ProgramSpec) bool {
	empty := program.Copy()
	empty.Instructions = asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}
	p, err := ebpf.NewProgram(empty)
	if err != nil {
		return false
	}
	p.Close()
	return true
}

func (p *Probe) attach(ownPodOnly bool) error {
	if program := p.coll.Programs["lto_none"]; program != nil {
		none, err := program.Run(&ebpf.RunOptions{})
		if err != nil {
			return fmt.Errorf("check the kernel configuration: %w", err)
		}
		if none != 1 {
			return ErrLTO
		}
	}
	if err := p.run("init", nil); err != nil {
		return fmt.Errorf("find the root directory of the host: %w", err)
	}
	if err := p.coll.Variables["own_root_audited"].Get(&p.OwnRootAudited); err != nil {
		return err
	}
	if ownPodOnly {
		if err := p.limitToOwnPod(); err != nil {
			return fmt.Errorf("find the pod of this container: %w", err)
		}
	}
	table := p.coll.Maps["syscalls"]
	for nr, s := range syscallTable {
		if err := table.Put(nr, [2]uint8{s.path, s.dirfd}); err != nil {
			return fmt.Errorf("fill the syscall table: %w", err)
		}
	}
	var err error
	if p.reader, err = ringbuf.NewReader(p.coll.Maps["events"]); err != nil {
		return fmt.Errorf("open the event buffer: %w", err)
	}
	for name, program := range p.coll.Programs {
		if program.Type() != ebpf.Tracing {
			continue // run from here
		}
		l, err := link.AttachTracing(link.TracingOptions{Program: program})
		if err != nil {
			return fmt.Errorf("attach %s: %w", name, err)
		}
		p.links = append(p.links, l)
	}
	return p.coll.Variables["recording"].Set(true)
}

func (p *Probe) limitToOwnPod() error {
	if err := p.run("own_cgroup", nil); err != nil {
		return err
	}
	var own rawCgroupPath
	if err := p.coll.Maps["own"].Lookup(uint32(0), &own); err != nil {
		return err
	}
	up, ok := cgroup.LevelsToPod(own.String())
	if !ok {
		return fmt.Errorf("cgroup %q is not a container in a pod", own.String())
	}
	return p.run("set_scope", uint32(up))
}

// SetTesting also audits child processes of this one on every filesystem.
func (p *Probe) SetTesting(on bool) error { return p.coll.Variables["testing"].Set(on) }

// run executes a program that returns 0 on success.
func (p *Probe) run(name string, arg any) error {
	ret, err := p.coll.Programs[name].Run(&ebpf.RunOptions{Context: arg})
	if err == nil && ret != 0 {
		err = fmt.Errorf("%s returned %d", name, int32(ret))
	}
	return err
}

// Flush makes Drain return once every event recorded so far has been read.
func (p *Probe) Flush() error { return p.reader.Flush() }

// Drain passes events to f until Flush is called and everything recorded
// before that has been read.
func (p *Probe) Drain(f func(Event)) error {
	for {
		err := p.reader.ReadInto(&p.record)
		if errors.Is(err, ringbuf.ErrFlushed) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read events: %w", err)
		}
		e, err := decode(p.record.RawSample)
		if err != nil {
			return err
		}
		f(e)
	}
}

// Counter tells how often an operation was performed, and how many of these a read-only
// mount would not have changed.
type Counter struct{ Total, Harmless uint64 }

// Refused returns how often a read-only mount would have refused the operation.
func (c Counter) Refused() uint64 { return c.Total - min(c.Total, c.Harmless) }

// Count returns the counter of an operation.
func (p *Probe) Count(id ID) Counter {
	var c Counter
	if err := p.coll.Maps["counts"].Lookup(id, &c); err != nil {
		return Counter{Total: 1} // the map was full; the operation is reported once per event
	}
	return c
}

// Forget removes the counters of operations. If one of them happens again, there is
// another event.
func (p *Probe) Forget(ids []ID) {
	for _, id := range ids {
		_ = p.coll.Maps["counts"].Delete(id) // it may be gone already
	}
}

// Lost returns how many operations went unrecorded, because the event buffer
// was full or because a hook did not run. Unless both are zero, the audit
// is incomplete.
func (p *Probe) Lost() (dropped, missed uint64, err error) {
	if err := p.coll.Maps["dropped"].Lookup(uint32(0), &dropped); err != nil {
		return 0, 0, fmt.Errorf("read the drop counter: %w", err)
	}
	for _, program := range p.hooks {
		s, err := program.Stats()
		if err != nil {
			return 0, 0, fmt.Errorf("read the miss counter of %s: %w", program, err)
		}
		missed += s.RecursionMisses
	}
	return dropped, missed, nil
}

// Detach stops recording. Events already recorded can still be read.
func (p *Probe) Detach() error {
	errs := []error{p.coll.Variables["recording"].Set(false)}
	for _, l := range p.links {
		errs = append(errs, l.Close())
	}
	p.links = nil
	return errors.Join(errs...)
}

// Close releases everything.
func (p *Probe) Close() {
	_ = p.Detach()
	if p.reader != nil {
		_ = p.reader.Close()
	}
	p.coll.Close()
}

func decode(b []byte) (Event, error) {
	var r rawEvent
	raw := unsafe.Slice((*byte)(unsafe.Pointer(&r)), unsafe.Sizeof(r))
	if len(b) < len(raw) {
		return Event{}, fmt.Errorf("decode event: got %d bytes, want %d", len(b), len(raw))
	}
	copy(raw, b)
	op := fmt.Sprintf("syscall %d", r.Syscall)
	if s, ok := syscallTable[uint32(r.Syscall)]; ok {
		op = s.name
	}
	comm := unix.ByteSliceToString(r.Comm[:])
	if strings.HasPrefix(comm, "iou-") {
		op = "io_uring" // a kernel thread, which is not in a system call
	}
	return Event{
		ID:            r.ID,
		Hook:          r.Hook,
		Cgroup:        r.Cgroup,
		CgroupPath:    r.CgroupPath.String(),
		RuntimePath:   r.RuntimePath.String(),
		Hostname:      unix.ByteSliceToString(r.Hostname[:]),
		PID:           r.Tgid,
		TID:           r.Tid,
		Operation:     op,
		Comm:          comm,
		Executable:    names(r.Exe[:], nameLen, int(r.ExeComponents), r.ExeTruncated == 1),
		Parent:        unix.ByteSliceToString(r.Parent[:]),
		Path:          joinPath(&r),
		ContainerRoot: r.ContainerRoot == 1,
	}, nil
}

func joinPath(r *rawEvent) string {
	arg := unix.ByteSliceToString(r.Arg[:])
	if strings.HasPrefix(arg, "/") {
		return arg
	}
	path := names(r.Base[:], nameLen, int(r.Components), r.Truncated == 1)
	if arg != "" {
		path += "/" + arg
	}
	return path
}

func (p *rawCgroupPath) String() string {
	path := names(p.Name[:], cgroupNameLen, int(p.Used), p.Truncated == 1)
	if path == "" {
		return "/"
	}
	return path
}

// names joins path components of the given size that are stored deepest first.
func names(components []byte, size, used int, truncated bool) string {
	var b strings.Builder
	if truncated {
		b.WriteString("...")
	}
	for i := min(used, len(components)/size) - 1; i >= 0; i-- {
		b.WriteString("/" + unix.ByteSliceToString(components[i*size:(i+1)*size]))
	}
	return b.String()
}
