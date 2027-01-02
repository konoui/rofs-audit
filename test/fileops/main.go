// Command fileops performs file operations, to compare rofs-audit with a root
// filesystem that really is read-only. See test/compare.sh.
//
//	fileops prepare <root> <count>              create the files that "run" uses
//	fileops run <seed> <count>                  perform the operations, print how each one ended
//	fileops compare <directory> <hostname>...   check report.json of rofs-audit against the output
//	                                            of "run" on both kinds of root filesystems,
//	                                            <hostname>.read-only and <hostname>.writable
//	fileops bench <directory>                   measure how long it takes to open files
//
// Each operation first runs on each target. Then follow count random ones, with other
// flags, users and ways to name a file.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// targets are relative to a directory that each operation has for itself, or absolute.
// "#" stands for the number of the operation.
var targets = []string{
	"file", "root-only", "dir", "dir/", "missing", "missing/x", "file/x", "fifo", "hosts", ".",
	"link", "dangling", "to-volume", "to-new", "to-null", "to-hosts",
	"/etc/hosts", "/etc/hostname", "/etc/resolv.conf", "/vol/file", "/vol/hosts", "/vol/new#", "/vol.conf", "/dev/null", "/",
}

// call is what an operation gets: a target relative to at, and a name next to it.
type call struct {
	at     int
	target string
	other  string // another target; "new" unless the operation is random
	flags  int
}

type op struct {
	name  string
	base  int
	flags []int // for a random operation, any combination of them is added to base
	do    func(call) error
}

const rofs = "EROFS"

var openFlags = []int{unix.O_WRONLY, unix.O_RDWR, unix.O_CREAT, unix.O_EXCL, unix.O_TRUNC, unix.O_APPEND, unix.O_NOFOLLOW, unix.O_DIRECTORY, unix.O_PATH, unix.O_TMPFILE}

func open(name string, flags int) op {
	return op{"open " + name, flags, openFlags, func(c call) error {
		fd, err := unix.Openat(c.at, c.target, c.flags|unix.O_NONBLOCK|unix.O_CLOEXEC, 0o644)
		if err == nil {
			unix.Close(fd)
		}
		return err
	}}
}

// onFD runs f on a descriptor that was opened for reading.
func onFD(name string, f func(fd int) error) op {
	return op{name, 0, nil, func(c call) error {
		fd, err := unix.Openat(c.at, c.target, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		return f(fd)
	}}
}

// full returns the target as a path for system calls without a directory argument.
func (c call) full() string {
	if c.at == unix.AT_FDCWD || path.IsAbs(c.target) {
		return c.target
	}
	return fmt.Sprintf("/proc/self/fd/%d/%s", c.at, c.target)
}

var noFollow = []int{unix.AT_SYMLINK_NOFOLLOW}

var ops = []op{
	open("read", 0), open("write", unix.O_WRONLY), open("read-write", unix.O_RDWR),
	open("append", unix.O_WRONLY|unix.O_APPEND), open("truncate", unix.O_WRONLY|unix.O_TRUNC),
	open("read truncate", unix.O_TRUNC), open("create", unix.O_WRONLY|unix.O_CREAT),
	open("create read", unix.O_CREAT), open("create truncate", unix.O_WRONLY|unix.O_CREAT|unix.O_TRUNC),
	open("create exclusive", unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL), open("tmpfile", unix.O_RDWR|unix.O_TMPFILE),
	{"openat2 write", 0, []int{unix.RESOLVE_NO_SYMLINKS, unix.RESOLVE_BENEATH, unix.RESOLVE_NO_XDEV}, func(c call) error {
		how := unix.OpenHow{Flags: unix.O_WRONLY | unix.O_NONBLOCK, Resolve: uint64(c.flags)}
		fd, err := unix.Openat2(c.at, c.target, &how)
		for err == unix.EAGAIN { // something was renamed or mounted at the same time
			fd, err = unix.Openat2(c.at, c.target, &how)
		}
		if err == nil {
			unix.Close(fd)
		}
		return err
	}},
	{"truncate", 0, nil, func(c call) error { return unix.Truncate(c.full(), 1) }},
	{"mkdir", 0, nil, func(c call) error { return unix.Mkdirat(c.at, c.target, 0o755) }},
	{"mkfifo", 0, nil, func(c call) error { return unix.Mknodat(c.at, c.target, unix.S_IFIFO|0o644, 0) }},
	{"mknod file", 0, nil, func(c call) error { return unix.Mknodat(c.at, c.target, unix.S_IFREG|0o644, 0) }},
	{"unlink", 0, nil, func(c call) error { return unix.Unlinkat(c.at, c.target, 0) }},
	{"rmdir", 0, nil, func(c call) error { return unix.Unlinkat(c.at, c.target, unix.AT_REMOVEDIR) }},
	{"symlink", 0, nil, func(c call) error { return unix.Symlinkat("x", c.at, c.target) }},
	{"link from", 0, []int{unix.AT_SYMLINK_FOLLOW}, func(c call) error { return unix.Linkat(c.at, c.target, c.at, c.other, c.flags) }},
	{"link to", 0, nil, func(c call) error { return unix.Linkat(c.at, "file", c.at, c.target, 0) }},
	{"rename from", 0, []int{unix.RENAME_NOREPLACE, unix.RENAME_EXCHANGE, unix.RENAME_WHITEOUT}, func(c call) error {
		return unix.Renameat2(c.at, c.target, c.at, c.other, uint(c.flags))
	}},
	{"rename to", 0, nil, func(c call) error { return unix.Renameat(c.at, "file", c.at, c.target) }},
	{"bind socket", 0, nil, func(c call) error {
		fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		return unix.Bind(fd, &unix.SockaddrUnix{Name: c.full()})
	}},
	// These must not change who can use the files that all operations share.
	{"chmod", 0, noFollow, func(c call) error { return unix.Fchmodat(c.at, c.target, 0o755, c.flags) }},
	{"chown", 0, noFollow, func(c call) error { return unix.Fchownat(c.at, c.target, 0, 0, c.flags) }},
	{"utimes", 0, noFollow, func(c call) error { return unix.UtimesNanoAt(c.at, c.target, make([]unix.Timespec, 2), c.flags) }},
	{"setxattr", 0, nil, func(c call) error { return unix.Setxattr(c.full(), "user.a", []byte("1"), 0) }},
	{"lsetxattr", 0, nil, func(c call) error { return unix.Lsetxattr(c.full(), "user.a", []byte("1"), 0) }},
	{"removexattr", 0, nil, func(c call) error { return unix.Removexattr(c.full(), "user.b") }},
	{"access", 0, []int{unix.AT_EACCESS}, func(c call) error { return unix.Faccessat(c.at, c.target, unix.W_OK, c.flags) }},
	{"access read", 0, nil, func(c call) error { return unix.Faccessat(c.at, c.target, unix.R_OK, 0) }},
	onFD("fchmod", func(fd int) error { return unix.Fchmod(fd, 0o755) }),
	onFD("fchown", func(fd int) error { return unix.Fchown(fd, 0, 0) }),
	onFD("futimes", func(fd int) error {
		var ts [2]unix.Timespec
		if _, _, e := unix.Syscall6(unix.SYS_UTIMENSAT, uintptr(fd), 0, uintptr(unsafe.Pointer(&ts)), 0, 0, 0); e != 0 {
			return e
		}
		return nil
	}),
	onFD("fsetxattr", func(fd int) error { return unix.Fsetxattr(fd, "user.a", []byte("1"), 0) }),
	onFD("fremovexattr", func(fd int) error { return unix.Fremovexattr(fd, "user.b") }),
	onFD("ioctl setflags", func(fd int) error { return unix.IoctlSetPointerInt(fd, unix.FS_IOC_SETFLAGS, 0) }),
	onFD("ioctl fssetxattr", func(fd int) error {
		var attr [28]byte
		if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), 0x401c5820, uintptr(unsafe.Pointer(&attr))); e != 0 {
			return e
		}
		return nil
	}),
}

// step is one planned operation.
type step struct {
	call
	op    op
	uid   int
	style string
}

// styles are the ways to name a target.
var styles = []string{"absolute", "relative", "dirfd", "dotdot", "procfd"}

func plan(seed uint64, count int) []step {
	var steps []step
	for _, o := range ops {
		for _, t := range targets {
			steps = append(steps, step{call: call{target: t, other: "new", flags: o.base}, op: o, style: "absolute"})
		}
	}
	r := rand.New(rand.NewPCG(seed, 0))
	pick := func(from []string) string { return from[r.IntN(len(from))] }
	for range count {
		o := ops[r.IntN(len(ops))]
		s := step{call: call{target: pick(targets), other: pick(targets), flags: o.base}, op: o, style: pick(styles), uid: 1000 * r.IntN(2)}
		for _, f := range o.flags {
			if r.IntN(4) == 0 {
				s.flags |= f
			}
		}
		if s.isOpen() && s.flags&unix.O_ACCMODE == unix.O_ACCMODE { // neither reads nor writes
			s.flags &^= unix.O_WRONLY
		}
		steps = append(steps, s)
	}
	return steps
}

func (s step) String() string {
	out := s.op.name + " " + s.target
	if s.other != "new" && strings.HasSuffix(s.op.name, " from") {
		out += " to " + s.other
	}
	if s.flags != s.op.base {
		out += fmt.Sprintf(" flags=%#x", s.flags)
	}
	if s.style != "absolute" {
		out += " " + s.style
	}
	if s.uid != 0 {
		out += fmt.Sprintf(" uid=%d", s.uid)
	}
	return out
}

func (s step) isOpen() bool { return strings.HasPrefix(s.op.name, "open") }

// overReported reports whether docs/design.md lists the operation as one that is reported
// although a read-only root filesystem does not change its outcome.
func (s step) overReported(outcome string) bool {
	if s.op.name == "access" {
		return slices.Contains([]string{"hosts", "hostname", "resolv.conf"}, path.Base(s.target)) || s.target == "to-hosts"
	}
	return s.isOpen() && (outcome != "ok" || s.flags&unix.O_CREAT != 0 && (s.target == "link" || s.target == "to-hosts"))
}

func tree(root string, i int) string { return filepath.Join(root, "t", strconv.Itoa(i)) }

// prepare gives every operation its own files, so that none depends on what an earlier
// one did, and all of them are in a lower layer of the image.
func prepare(root string, count int) error {
	unix.Umask(0)
	err := errors.Join(os.MkdirAll(filepath.Join(root, "vol"), 0o777), os.WriteFile(filepath.Join(root, "vol.conf"), nil, 0o666))
	for _, f := range []string{"file", "hosts"} {
		err = errors.Join(err, os.WriteFile(filepath.Join(root, "vol", f), []byte("data"), 0o666))
	}
	for i := range plan(0, count) {
		dir := tree(root, i)
		err = errors.Join(err, os.MkdirAll(filepath.Join(dir, "dir"), 0o777), os.Chmod(dir, 0o777),
			os.WriteFile(filepath.Join(dir, "file"), []byte("data"), 0o666),
			os.WriteFile(filepath.Join(dir, "hosts"), []byte("data"), 0o666),
			os.WriteFile(filepath.Join(dir, "root-only"), []byte("data"), 0o600),
			unix.Mkfifo(filepath.Join(dir, "fifo"), 0o666))
		for name, to := range map[string]string{
			"link": "file", "dangling": "missing", "to-volume": "/vol/file", "to-new": fmt.Sprintf("/vol/link%d", i),
			"to-null": "/dev/null", "to-hosts": "/etc/hosts",
		} {
			err = errors.Join(err, os.Symlink(to, filepath.Join(dir, name)))
		}
	}
	return err
}

func setComm(name string) error {
	b := append([]byte(name), 0)
	return unix.Prctl(unix.PR_SET_NAME, uintptr(unsafe.Pointer(&b[0])), 0, 0, 0)
}

// setUID changes the user of this thread only.
func setUID(uid int) error {
	if _, _, e := unix.Syscall(unix.SYS_SETRESUID, ^uintptr(0), uintptr(uid), ^uintptr(0)); e != 0 {
		return e
	}
	return nil
}

// perform runs s in its directory and returns how it ended. The name of the thread tells
// which operation an event belongs to.
func perform(i int, s step) (outcome string, err error) {
	dir := tree("/", i)
	if err := unix.Chdir(dir); err != nil {
		return "", err
	}
	fd, err := unix.Open(dir, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	defer unix.Close(fd)
	name := func(target string) string {
		target = strings.ReplaceAll(target, "#", strconv.Itoa(i))
		if path.IsAbs(target) {
			return target
		}
		switch s.style {
		case "absolute":
			return dir + "/" + target
		case "dotdot":
			return fmt.Sprintf("dir/../../%d/%s", i, target)
		case "procfd":
			return fmt.Sprintf("/proc/self/fd/%d/%s", fd, target)
		}
		return target
	}
	c := call{at: unix.AT_FDCWD, target: name(s.target), other: name(s.other), flags: s.flags}
	if s.style == "dirfd" {
		c.at = fd
	}
	if err := errors.Join(setUID(s.uid), setComm("op"+strconv.Itoa(i))); err != nil {
		return "", err
	}
	outcome = "ok"
	if err := s.op.do(c); err != nil {
		outcome = unix.ErrnoName(err.(unix.Errno))
	}
	return outcome, errors.Join(setComm("fileops"), setUID(0))
}

func run(seed uint64, count int) error {
	runtime.LockOSThread()
	unix.Umask(0)
	out := bufio.NewWriter(os.Stdout)
	for i, s := range plan(seed, count) {
		outcome, err := perform(i, s)
		if err != nil {
			return fmt.Errorf("operation %d (%s): %w", i, s, err)
		}
		fmt.Fprintf(out, "op%d\t%s\t%s\t%t\n", i, s, outcome, s.overReported(outcome))
	}
	return out.Flush()
}

// outcomes reads the output of run.
func outcomes(file string) ([][]string, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var out [][]string
	for line := range strings.Lines(string(data)) {
		fields := strings.Split(strings.TrimSuffix(line, "\n"), "\t")
		if len(fields) != 4 {
			return nil, fmt.Errorf("%s: unexpected line %q", file, line)
		}
		out = append(out, fields)
	}
	return out, nil
}

func compare(dir string, hostnames []string) error {
	file, err := os.Open(filepath.Join(dir, "report.json"))
	if err != nil {
		return err
	}
	defer file.Close()
	reported := map[string]bool{}
	verdict := ""
	for d := json.NewDecoder(file); ; {
		var line struct{ Verdict, Hostname, Process string }
		if err := d.Decode(&line); err == io.EOF {
			break
		} else if err != nil {
			return fmt.Errorf("report.json: %w", err)
		}
		if line.Verdict != "" {
			verdict = line.Verdict
		} else {
			reported[line.Hostname+" "+line.Process] = true
		}
	}
	if verdict != "clean" && verdict != "violations" {
		return fmt.Errorf("the audit did not finish, its verdict is %q", verdict)
	}
	failed := false
	for _, name := range hostnames {
		readOnly, err := outcomes(filepath.Join(dir, name+".read-only"))
		if err != nil {
			return err
		}
		writable, err := outcomes(filepath.Join(dir, name+".writable"))
		if err != nil {
			return err
		}
		if len(readOnly) != len(writable) {
			return fmt.Errorf("%s: %d operations, but %d on a writable root filesystem", name, len(readOnly), len(writable))
		}
		var refused, missed, extra, listed int
		for i, fields := range readOnly {
			process, operation, outcome, overReported := fields[0], fields[1], fields[2], fields[3] == "true"
			// The audit relies on EROFS being the only difference.
			if before := writable[i][2]; outcome != rofs && outcome != before {
				failed = true
				fmt.Printf("CHANGED: %s: %s: %s instead of %s on a read-only root filesystem\n", name, operation, outcome, before)
			}
			inReport := reported[name+" "+process]
			switch {
			case outcome == rofs:
				refused++
				if !inReport {
					missed++
					fmt.Printf("MISSED: %s: %s\n", name, operation)
				}
			case inReport && overReported:
				listed++
			case inReport:
				extra++
				fmt.Printf("WRONG: %s: %s would have the same result (%s)\n", name, operation, outcome)
			}
		}
		fmt.Printf("%s: %d operations, %d fail with EROFS, %d of them missed. Reported although the result is the same: %d, and %d that docs/design.md lists\n",
			name, len(readOnly), refused, missed, extra, listed)
		failed = failed || missed > 0 || extra > 0 || refused == 0
	}
	if failed {
		return errors.New("the report differs from a read-only root filesystem")
	}
	return nil
}

func bench(dir string) error {
	const rounds, calls = 7, 40000
	for _, b := range []struct {
		name, path string
		flags      int
	}{
		{"root read", "/etc/passwd", unix.O_RDONLY}, {"root write", "/etc/passwd", unix.O_WRONLY},
		{"volume write", dir + "/bench", unix.O_WRONLY | unix.O_CREAT},
	} {
		best := time.Hour
		for range rounds {
			start := time.Now()
			for range calls {
				fd, err := unix.Open(b.path, b.flags, 0o644)
				if err != nil {
					return err
				}
				unix.Close(fd)
			}
			best = min(best, time.Since(start)/calls)
		}
		fmt.Printf("  %s: %v", b.name, best)
	}
	fmt.Println()
	return nil
}

func number(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fileops:", err)
		os.Exit(2)
	}
	return n
}

func main() {
	err := errors.New("see the top of main.go for the arguments")
	switch args := os.Args[1:]; {
	case len(args) == 3 && args[0] == "prepare":
		err = prepare(args[1], number(args[2]))
	case len(args) == 3 && args[0] == "run":
		err = run(uint64(number(args[1])), number(args[2]))
	case len(args) > 2 && args[0] == "compare":
		err = compare(args[1], args[2:])
	case len(args) == 2 && args[0] == "bench":
		err = bench(args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "fileops:", err)
		os.Exit(1)
	}
}
