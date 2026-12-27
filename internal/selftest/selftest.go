// Package selftest checks, on the running kernel, that the audit records every
// operation that a read-only root filesystem refuses.
//
// Each operation runs on a writable overlayfs with the audit attached. The full
// test also runs it on a read-only one, to learn what the kernel really does.
// The light test relies on a list instead and mounts nothing.
//
// In both, the overlayfs is the root filesystem of the process, as in a
// container, so that the report has to include the operations.
package selftest

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/konoui/rofs-audit/internal/probe"
	"github.com/konoui/rofs-audit/internal/report"
	"github.com/konoui/rofs-audit/internal/uring"
)

// WorkerArg makes the binary run the operations instead of the command line.
const WorkerArg = "__selftest-worker"

// Result compares the kernel's behaviour with the audit for one operation.
type Result struct {
	Op       string `json:"op"`
	ReadOnly string `json:"read_only"` // outcome on the read-only mount
	Writable string `json:"writable"`  // outcome on the writable mount
	Recorded bool   `json:"recorded"`  // and would be reported for a container
}

// Missed reports a gap: the kernel refuses the operation, the audit is silent.
func (r Result) Missed() bool { return r.ReadOnly == "EROFS" && !r.Recorded && !r.Skipped() }

// Skipped reports an operation that is not available here.
func (r Result) Skipped() bool { return r.Writable == errUnavailable.Error() }

// Extra reports an operation that is recorded although it would succeed.
func (r Result) Extra() bool { return r.ReadOnly != "EROFS" && r.Recorded }

// Unexpected reports that the list used by the light test is wrong for this
// kernel.
func (r Result) Unexpected() bool {
	return !r.Skipped() && slices.ContainsFunc(ops, func(o op) bool { return o.name == r.Op && o.refused != (r.ReadOnly == "EROFS") })
}

// shm is a tmpfs that containers can usually write to even if their root
// filesystem is read-only.
const shm = "/dev/shm"

// lightDir returns a directory for the light test: wanted, or one that it chooses if
// wanted is empty. If the light test is not possible, dir is empty. If dir is not on
// the root filesystem, dev is the device number of its filesystem. This must not try to
// write: on the root filesystem, that would be recorded.
func lightDir(wanted string) (dir string, dev uint32, err error) {
	var fs unix.Statfs_t
	if err := unix.Statfs("/", &fs); err != nil {
		return "", 0, err
	}
	if fs.Type != unix.OVERLAYFS_SUPER_MAGIC {
		if wanted != "" {
			return "", 0, errors.New("--selftest-dir needs a container with its root filesystem on overlayfs")
		}
		return "", 0, nil
	}
	var root unix.Stat_t
	if err := unix.Stat("/", &root); err != nil {
		return "", 0, err
	}
	rootWritable := fs.Flags&unix.ST_RDONLY == 0
	check := func(dir string) (dev uint32, err error) {
		var st unix.Stat_t
		if err := errors.Join(unix.Stat(dir, &st), unix.Statfs(dir, &fs)); err != nil {
			return 0, err
		}
		if st.Dev == root.Dev && rootWritable {
			return 0, nil
		}
		if st.Dev == root.Dev || fs.Flags&unix.ST_RDONLY != 0 {
			return 0, unix.EROFS
		}
		return deviceOf(dir)
	}
	if wanted != "" {
		if dev, err = check(wanted); err != nil {
			return "", 0, fmt.Errorf("self-test directory %s: %w", wanted, err)
		}
		return wanted, dev, nil
	}
	if rootWritable {
		if dev, err := check(os.TempDir()); err == nil && dev == 0 {
			return os.TempDir(), 0, nil
		}
		return "/", 0, nil
	}
	for _, dir := range []string{shm, os.TempDir()} {
		if dev, err := check(dir); err == nil {
			return dir, dev, nil
		}
	}
	return "", 0, nil
}

// deviceOf returns the kernel's device number of the filesystem that dir is on. On
// btrfs, stat() returns another one.
func deviceOf(dir string) (uint32, error) {
	var st unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, dir, 0, unix.STATX_MNT_ID, &st); err != nil {
		return 0, err
	}
	mounts, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return 0, err
	}
	for line := range strings.Lines(string(mounts)) {
		var id, parent uint64
		var major, minor uint32
		if _, err := fmt.Sscanf(line, "%d %d %d:%d", &id, &parent, &major, &minor); err == nil && id == st.Mnt_id {
			return major<<20 | minor, nil
		}
	}
	return 0, errors.New("mount not found")
}

// reported tells whether an event of the self-test is in the report. Besides
// what the report says, the event must show that the process has the overlayfs
// as its root: that is what tells an application from the container runtime if
// the container is not recognized by its cgroup.
func reported(p *probe.Probe, e probe.Event) bool {
	return e.ContainerRoot && !report.Ignored(e) && p.Count(e.ID) > 0
}

// Run executes the self-test against a started probe. It fails if the audit
// missed an operation that the read-only mount refused.
//
// Unless full is set, it is the light test if that is possible. dir is a directory for
// it, or empty to choose one. The full test needs CAP_SYS_ADMIN.
//
// Operations of other processes that are recorded meanwhile go to other. They
// must not be discarded, because the probe reports a repeated operation once.
func Run(p *probe.Probe, full bool, dir string, other func(probe.Event)) ([]Result, error) {
	var dev uint32
	var err error
	if !full {
		if dir, dev, err = lightDir(dir); err != nil {
			return nil, err
		}
	}
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	// The worker is recognized by its process name. Its PID would not do: events
	// carry the host's PID, which differs from ours in a PID namespace.
	var token [4]byte
	if _, err := rand.Read(token[:]); err != nil {
		return nil, err
	}
	prefix := hex.EncodeToString(token[:]) + ":"
	cmd := exec.Command(self, WorkerArg, prefix, dir)
	cmd.Stderr = os.Stderr
	if dir == "" {
		cmd.SysProcAttr = &syscall.SysProcAttr{Unshareflags: syscall.CLONE_NEWNS}
	}
	if err := p.SetTestDev(dev); err != nil {
		return nil, err
	}
	out, err := cmd.Output()
	if err := p.SetTestDev(0); err != nil {
		return nil, err
	}
	if errors.Is(err, unix.EPERM) && dir == "" {
		return nil, fmt.Errorf("the self-test needs a container with its root filesystem on overlayfs and a writable "+
			"directory (see --selftest-dir), or CAP_SYS_ADMIN to mount an overlayfs itself: %w", err)
	}
	if err != nil {
		return nil, fmt.Errorf("self-test worker: %w", err)
	}
	var results []Result
	if err := json.Unmarshal(out, &results); err != nil {
		return nil, fmt.Errorf("self-test worker output: %w", err)
	}
	if err := p.Flush(); err != nil {
		return nil, err
	}
	var events []probe.Event
	if err := p.Drain(func(e probe.Event) { events = append(events, e) }); err != nil {
		return nil, err
	}
	recorded := map[int]bool{}
	// On another filesystem, only the hooks are tested. The operation that always
	// is on the root filesystem has to pass the rest.
	pass := func(e probe.Event) bool { return reported(p, e) || dev != 0 && e.Dev == dev && p.Count(e.ID) > 0 }
	var pid uint32              // the worker's, as seen by the host
	threads := map[string]int{} // operations by the kernel thread that performs them
	for _, e := range events {
		name, ok := strings.CutPrefix(e.Comm, prefix)
		if !ok {
			continue
		}
		pid = e.PID
		if i, err := strconv.Atoi(strings.TrimPrefix(name, uringMark)); err != nil {
			continue
		} else if strings.HasPrefix(name, uringMark) {
			threads[uring.WorkerName(e.TID)] = i
		} else if pass(e) {
			recorded[i] = true
		}
	}
	for _, e := range events {
		if strings.HasPrefix(e.Comm, prefix) {
			continue
		}
		if e.PID != pid {
			if dev == 0 || e.Dev != dev {
				other(e)
			}
		} else if i, ok := threads[e.Comm]; ok && pass(e) {
			recorded[i] = true
		}
	}
	return results, compare(results, recorded)
}

// compare fills in Recorded; recorded holds indexes into results.
func compare(results []Result, recorded map[int]bool) error {
	refused := 0
	var missed []string
	for i := range results {
		r := &results[i]
		r.Recorded = recorded[i]
		if r.ReadOnly == "EROFS" && !r.Skipped() {
			refused++
		}
		if r.Missed() {
			missed = append(missed, r.Op)
		}
	}
	if refused == 0 {
		return errors.New("self-test is invalid: the read-only mount refused nothing")
	}
	if len(missed) > 0 {
		return fmt.Errorf("the audit missed: %s", strings.Join(missed, ", "))
	}
	return nil
}

// Worker runs the operations and prints the outcomes: the light test in dir, or
// the full test if dir is empty. For the full test it must be started in its own
// mount namespace, which takes all test mounts down when it exits.
//
// While an operation runs on the writable mount, the process name is prefix
// followed by the index of its result; otherwise it is only prefix.
func Worker(prefix, dir string) error {
	runtime.LockOSThread()
	if err := setComm(prefix); err != nil {
		return err
	}
	var results []Result
	var err error
	if dir == "" {
		results, err = full(prefix)
	} else {
		results, err = light(prefix, dir)
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(results)
}

func light(prefix, parent string) ([]Result, error) {
	dir, err := os.MkdirTemp(parent, "rofs-audit-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	xattrs = "user."
	if err := prepare(dir); err != nil {
		return nil, fmt.Errorf("prepare test files: %w", err)
	}
	var results []Result
	for _, o := range ops {
		if o.name == bindMount {
			continue
		}
		got, err := runAs(prefix+strconv.Itoa(len(results)), prefix, o, dir)
		if err != nil {
			return nil, err
		}
		r := Result{Op: o.name, ReadOnly: "ok", Writable: got}
		if o.refused {
			r.ReadOnly = "EROFS"
		}
		results = append(results, r)
	}
	return results, nil
}

func full(prefix string) ([]Result, error) {
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return nil, fmt.Errorf("make mounts private: %w", err)
	}
	root, err := os.MkdirTemp("", "rofs-audit-")
	if err != nil {
		root, err = os.MkdirTemp(shm, "rofs-audit-")
	}
	if err != nil {
		return nil, err
	}
	defer os.Remove(root)
	if err := unix.Mount("tmpfs", root, "tmpfs", 0, "size=16m"); err != nil {
		return nil, fmt.Errorf("mount tmpfs: %w", err)
	}
	defer unix.Unmount(root, unix.MNT_DETACH)

	results := make([]Result, len(ops))
	for _, readOnly := range []bool{true, false} {
		dir, err := mountOverlay(filepath.Join(root, fmt.Sprintf("ro-%t", readOnly)), readOnly)
		if err != nil {
			return nil, err
		}
		err = inRoot(dir, func() error {
			for i, o := range ops {
				comm := prefix
				if !readOnly {
					comm += strconv.Itoa(i)
				}
				got, err := runAs(comm, prefix, o, "/")
				if err != nil {
					return err
				}
				results[i].Op = o.name
				if readOnly {
					results[i].ReadOnly = got
				} else {
					results[i].Writable = got
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return results, nil
}

// inRoot calls f with dir as the root directory of this process.
func inRoot(dir string, f func() error) error {
	old, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(old)
	if err := unix.Chroot(dir); err != nil {
		return fmt.Errorf("enter the test filesystem: %w", err)
	}
	return errors.Join(f(), unix.Fchdir(old), unix.Chroot("."))
}

// runAs runs o while the thread has the name comm.
func runAs(comm, idle string, o op, dir string) (string, error) {
	if strings.HasPrefix(o.name, uringPrefix) {
		return runUring(comm, idle, o, dir)
	}
	if err := setComm(comm); err != nil {
		return "", err
	}
	got := outcome(o.run(dir))
	return got, setComm(idle)
}

// uringMark precedes the index in the name of a thread that is about to use
// io_uring.
const uringMark = "@"

// runUring runs o in a new thread. The kernel thread that performs the operation
// is named after its ID. To make the ID known, the new thread first does
// something that is recorded.
func runUring(comm, idle string, o op, dir string) (got string, err error) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread() // and never unlock: the thread ends here
		if index := strings.TrimPrefix(comm, idle); index != "" {
			if err = setComm(idle + uringMark + index); err != nil {
				return
			}
			_ = unix.Access(file(dir), unix.W_OK)
		}
		if err = setComm(comm); err == nil {
			got = outcome(o.run(dir))
		}
	}()
	<-done
	return got, err
}

func mountOverlay(base string, readOnly bool) (string, error) {
	lower, upper, work := filepath.Join(base, "lower"), filepath.Join(base, "upper"), filepath.Join(base, "work")
	merged := filepath.Join(base, "merged")
	for _, d := range []string{filepath.Join(lower, "bind"), upper, work, merged} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return "", err
		}
	}
	if err := prepare(lower); err != nil {
		return "", fmt.Errorf("prepare test files: %w", err)
	}
	opts := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s", lower, upper, work)
	if err := unix.Mount("overlay", merged, "overlay", 0, opts); err != nil {
		return "", fmt.Errorf("mount overlayfs: %w", err)
	}
	if readOnly { // the same remount that container runtimes use
		if err := unix.Mount("", merged, "", unix.MS_REMOUNT|unix.MS_BIND|unix.MS_RDONLY, ""); err != nil {
			return "", fmt.Errorf("remount read-only: %w", err)
		}
	}
	if err := unix.Mount(filepath.Join(merged, "sub"), filepath.Join(merged, "bind"), "", unix.MS_BIND, ""); err != nil {
		return "", fmt.Errorf("bind mount: %w", err)
	}
	return merged, nil
}

func setComm(name string) error {
	b := make([]byte, 16)
	copy(b[:15], name)
	return unix.Prctl(unix.PR_SET_NAME, uintptr(unsafe.Pointer(&b[0])), 0, 0, 0)
}

func outcome(err error) string {
	if err == nil {
		return "ok"
	}
	var e syscall.Errno
	if errors.As(err, &e) {
		return unix.ErrnoName(e)
	}
	return err.Error()
}
