// Package selftest proves, on the running kernel, that the audit records every
// operation that a read-only root filesystem refuses.
//
// Each operation runs twice on overlayfs: once mounted read-only, to learn
// what the kernel really does, and once writable with the audit attached.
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
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/konoui/rofs-audit/internal/probe"
)

// WorkerArg makes the binary run the operations instead of the command line.
const WorkerArg = "__selftest-worker"

// Result compares the kernel's behaviour with the audit for one operation.
type Result struct {
	Op       string `json:"op"`
	ReadOnly string `json:"read_only"` // outcome on the read-only mount
	Writable string `json:"writable"`  // outcome on the writable mount
	Recorded bool   `json:"recorded"`
}

// Missed reports a gap: the kernel refuses the operation, the audit is silent.
func (r Result) Missed() bool { return r.ReadOnly == "EROFS" && !r.Recorded }

// Extra reports an operation that is recorded although it would succeed.
func (r Result) Extra() bool { return r.ReadOnly != "EROFS" && r.Recorded }

// Run executes the self-test against a started probe. It fails if the audit
// missed an operation that the read-only mount refused.
//
// Operations of other processes that are recorded meanwhile go to other. They
// must not be discarded, because the probe reports a repeated operation once.
func Run(p *probe.Probe, other func(probe.Event)) ([]Result, error) {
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
	cmd := exec.Command(self, WorkerArg, prefix)
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Unshareflags: syscall.CLONE_NEWNS}
	out, err := cmd.Output()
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
	recorded := map[int]bool{}
	err = p.Drain(func(e probe.Event) {
		name, ok := strings.CutPrefix(e.Comm, prefix)
		if !ok {
			other(e)
		} else if i, err := strconv.Atoi(name); err == nil {
			recorded[i] = true
		}
	})
	if err != nil {
		return nil, err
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
		if r.ReadOnly == "EROFS" {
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

// Worker runs every operation and prints the outcomes. It must be started in
// its own mount namespace, which takes all test mounts down when it exits.
// While an operation runs on the writable mount, the process name is prefix
// followed by the operation's index; otherwise it is only prefix.
func Worker(prefix string) error {
	runtime.LockOSThread()
	if err := setComm(prefix); err != nil {
		return err
	}
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("make mounts private: %w", err)
	}
	root, err := os.MkdirTemp("", "rofs-audit-")
	if err != nil {
		return err
	}
	defer os.Remove(root)
	if err := unix.Mount("tmpfs", root, "tmpfs", 0, "size=16m"); err != nil {
		return fmt.Errorf("mount tmpfs: %w", err)
	}
	defer unix.Unmount(root, unix.MNT_DETACH)

	results := make([]Result, len(ops))
	for _, readOnly := range []bool{true, false} {
		dir, err := mountOverlay(filepath.Join(root, fmt.Sprintf("ro-%t", readOnly)), readOnly)
		if err != nil {
			return err
		}
		for i, o := range ops {
			comm := prefix
			if !readOnly {
				comm += strconv.Itoa(i)
			}
			if err := setComm(comm); err != nil {
				return err
			}
			got := outcome(o.run(dir))
			if err := setComm(prefix); err != nil {
				return err
			}
			results[i].Op = o.name
			if readOnly {
				results[i].ReadOnly = got
			} else {
				results[i].Writable = got
			}
		}
	}
	return json.NewEncoder(os.Stdout).Encode(results)
}

func mountOverlay(base string, readOnly bool) (string, error) {
	lower, upper, work := filepath.Join(base, "lower"), filepath.Join(base, "upper"), filepath.Join(base, "work")
	merged, bind := filepath.Join(base, "merged"), filepath.Join(base, "bind")
	for _, d := range []string{lower, upper, work, merged, bind} {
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
	if err := unix.Mount(filepath.Join(merged, "sub"), bind, "", unix.MS_BIND, ""); err != nil {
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
