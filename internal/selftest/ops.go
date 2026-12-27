package selftest

import (
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/konoui/rofs-audit/internal/uring"
)

// op is one filesystem operation.
type op struct {
	name    string
	refused bool // a read-only mount refuses it with EROFS
	run     func(dir string) error
}

// errUnavailable is returned by operations that this kernel or seccomp does not
// offer to the self-test. They are skipped.
var errUnavailable = uring.ErrUnavailable

// uringPrefix marks operations that a kernel thread performs.
const uringPrefix = "uring_"

// bindMount is left out if the self-test does not mount anything.
const bindMount = "bind_mount"

// xattrs is the namespace of the extended attributes. Only "trusted." works on
// every tmpfs, only "user." works without CAP_SYS_ADMIN.
var xattrs = "trusted."

func file(dir string) string { return filepath.Join(dir, "file") }

func open(flags int, name string) func(string) error {
	return func(dir string) error { return openPath(filepath.Join(dir, name), flags) }
}

func openPath(path string, flags int) error {
	fd, err := unix.Open(path, flags|unix.O_CLOEXEC, 0o644)
	if err == nil {
		unix.Close(fd)
	}
	return err
}

// withoutOverride runs f while file permissions apply to this thread even if it is root.
func withoutOverride(f func() error) error {
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var caps [2]unix.CapUserData
	if unix.Capget(&header, &caps[0]) != nil {
		return errUnavailable
	}
	fewer := caps
	fewer[0].Effective &^= 1 << unix.CAP_DAC_OVERRIDE
	if unix.Capset(&header, &fewer[0]) != nil {
		return errUnavailable
	}
	defer unix.Capset(&header, &caps[0])
	return f()
}

// onFD runs f on a descriptor that was opened read-only.
func onFD(f func(fd int) error) func(string) error {
	return func(dir string) error {
		fd, err := unix.Open(file(dir), unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		return f(fd)
	}
}

// setFsxattr is FS_IOC_FSSETXATTR with an empty struct fsxattr.
func setFsxattr(fd int) error {
	const request = 0x401c5820
	var attr [28]byte
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), request, uintptr(unsafe.Pointer(&attr))); e != 0 {
		return e
	}
	return nil
}

// setFileAttr calls file_setattr(), new in Linux 6.17.
func setFileAttr(dir string) error {
	const number = 469 // on every architecture
	path, err := unix.BytePtrFromString(file(dir))
	if err != nil {
		return err
	}
	cwd := unix.AT_FDCWD
	var attr [24]byte
	call := func(size uintptr) unix.Errno {
		_, _, e := unix.Syscall6(number, uintptr(cwd), uintptr(unsafe.Pointer(path)), uintptr(unsafe.Pointer(&attr)), size, 0, 0)
		return e
	}
	// The kernel rejects the size 0 with EINVAL. Anything else comes from an
	// older kernel or from seccomp.
	if call(0) != unix.EINVAL {
		return errUnavailable
	}
	if e := call(unsafe.Sizeof(attr)); e != 0 {
		return e
	}
	return nil
}

// dedupe asks to share the data of a file with itself.
func dedupe(fd int) error {
	request := unix.FileDedupeRange{Src_length: 1, Info: []unix.FileDedupeRangeInfo{{Dest_fd: int64(fd)}}}
	if err := unix.IoctlFileDedupeRange(fd, &request); err == unix.EOPNOTSUPP {
		return errUnavailable // on tmpfs
	} else if err != nil {
		return err
	}
	if status := request.Info[0].Status; status < 0 {
		return unix.Errno(-status)
	}
	return nil
}

// rootfsUnlink always is on the root filesystem, wherever the test directory is.
const rootfsUnlink = "unlink_rootfs"

// ops covers each way into the hooked functions, plus operations that must
// stay allowed on a read-only mount (they show over-reporting, if any).
var ops = []op{
	{"read", false, open(unix.O_RDONLY, "file")},
	{"open_wronly", true, open(unix.O_WRONLY, "file")},
	{"open_rdwr", true, open(unix.O_RDWR, "file")},
	{"open_append", true, open(unix.O_WRONLY|unix.O_APPEND, "file")},
	{"open_trunc", true, open(unix.O_RDONLY|unix.O_TRUNC, "file")},
	{"open_creat_new", true, open(unix.O_CREAT|unix.O_WRONLY, "new")},
	{"open_creat_read", true, open(unix.O_CREAT|unix.O_RDONLY, "new_read")},
	{"open_creat_old", false, open(unix.O_CREAT|unix.O_RDONLY, "file")},
	{"open_tmpfile", true, open(unix.O_TMPFILE|unix.O_RDWR, ".")},
	{"open_fifo", false, open(unix.O_RDWR, "fifo")},
	{"openat2", true, func(d string) error {
		fd, err := unix.Openat2(unix.AT_FDCWD, file(d), &unix.OpenHow{Flags: unix.O_WRONLY})
		if err == nil {
			unix.Close(fd)
		}
		return err
	}},
	{"truncate", true, func(d string) error { return unix.Truncate(file(d), 1) }},
	{"mkdir", true, func(d string) error { return unix.Mkdir(filepath.Join(d, "newdir"), 0o755) }},
	{"mkdir_exists", false, func(d string) error { return unix.Mkdir(filepath.Join(d, "empty"), 0o755) }},
	{"rmdir", true, func(d string) error { return unix.Rmdir(filepath.Join(d, "rmdir")) }},
	{"mkfifo", true, func(d string) error { return unix.Mkfifo(filepath.Join(d, "newfifo"), 0o644) }},
	{"unlink", true, func(d string) error { return unix.Unlink(filepath.Join(d, "unlink")) }},
	{"unlink_missing", true, func(d string) error { return unix.Unlink(filepath.Join(d, "missing")) }},
	{rootfsUnlink, true, func(string) error { return unix.Unlink("/rofs-audit-selftest") }},
	// The harmless operations that follow must not hide the first one.
	{"unlink_then_exists", true, func(d string) error {
		err := unix.Unlink(filepath.Join(d, "missing"))
		_ = unix.Mkdir("/", 0o755)
		_ = open(unix.O_CREAT|unix.O_RDONLY, "file")(d)
		return err
	}},
	// Paths are cut after 255 bytes, so the records of these two look the same.
	{"open_creat_again", true, func(d string) error {
		long := d + strings.Repeat("/.", 128)
		err := withoutOverride(func() error { return openPath(long+"/locked/new", unix.O_CREAT|unix.O_RDONLY) })
		_ = openPath(long+"/file", unix.O_CREAT|unix.O_RDONLY)
		return err
	}},
	{"rename", true, func(d string) error { return unix.Rename(filepath.Join(d, "rename"), filepath.Join(d, "renamed")) }},
	{"rename2", true, func(d string) error {
		return unix.Renameat2(unix.AT_FDCWD, filepath.Join(d, "rename2"), unix.AT_FDCWD, filepath.Join(d, "renamed2"), unix.RENAME_NOREPLACE)
	}},
	{"link", true, func(d string) error { return unix.Link(file(d), filepath.Join(d, "link")) }},
	{"symlink", true, func(d string) error { return unix.Symlink("x", filepath.Join(d, "symlink")) }},
	{"unix_bind", true, func(d string) error {
		fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		return unix.Bind(fd, &unix.SockaddrUnix{Name: filepath.Join(d, "sock")})
	}},
	{"chmod", true, func(d string) error { return unix.Chmod(file(d), 0o644) }},
	{"fchmod", true, onFD(func(fd int) error { return unix.Fchmod(fd, 0o644) })},
	{"chown", true, func(d string) error { return unix.Chown(file(d), 0, 0) }},
	{"lchown", true, func(d string) error { return unix.Lchown(file(d), 0, 0) }},
	{"fchown", true, onFD(func(fd int) error { return unix.Fchown(fd, 0, 0) })},
	{"utimensat", true, func(d string) error { return unix.UtimesNanoAt(unix.AT_FDCWD, file(d), make([]unix.Timespec, 2), 0) }},
	{"futimens", true, onFD(func(fd int) error {
		var ts [2]unix.Timespec
		if _, _, e := unix.Syscall6(unix.SYS_UTIMENSAT, uintptr(fd), 0, uintptr(unsafe.Pointer(&ts)), 0, 0, 0); e != 0 {
			return e
		}
		return nil
	})},
	{"setxattr", true, func(d string) error { return unix.Setxattr(file(d), xattrs+"a", []byte("1"), 0) }},
	{"fsetxattr", true, onFD(func(fd int) error { return unix.Fsetxattr(fd, xattrs+"b", []byte("1"), 0) })},
	{"removexattr", true, func(d string) error { return unix.Removexattr(file(d), xattrs+"x") }},
	{"fremovexattr", true, onFD(func(fd int) error { return unix.Fremovexattr(fd, xattrs+"y") })},
	{"ioctl_setflags", true, onFD(func(fd int) error {
		return unix.IoctlSetPointerInt(fd, unix.FS_IOC_SETFLAGS, 0)
	})},
	{"ioctl_fsxattr", true, onFD(setFsxattr)},
	{"file_setattr", true, setFileAttr},
	{"dedupe", true, onFD(dedupe)},
	{"uring_open", true, func(d string) error { return uring.OpenWrite(file(d), true) }},
	{"uring_open_inline", true, func(d string) error { return uring.OpenWrite(file(d), false) }},
	{"uring_mkdir", true, func(d string) error { return uring.Mkdir(filepath.Join(d, "uring")) }},
	{"uring_symlink", true, func(d string) error { return uring.Symlink("x", filepath.Join(d, "uring_symlink")) }},
	{"uring_link", true, func(d string) error { return uring.Link(file(d), filepath.Join(d, "uring_link")) }},
	{"uring_rename", true, func(d string) error { return uring.Rename(filepath.Join(d, "uring1"), filepath.Join(d, "uring2")) }},
	{"uring_unlink", true, func(d string) error { return uring.Unlink(filepath.Join(d, "uring3")) }},
	{"uring_setxattr", true, func(d string) error { return uring.Setxattr(file(d), xattrs+"c", "1") }},
	{"uring_fsetxattr", true, onFD(func(fd int) error { return uring.Fsetxattr(fd, xattrs+"d", "1") })},
	{"access_w", true, func(d string) error { return unix.Access(file(d), unix.W_OK) }},
	{"access_w_dir", true, func(d string) error { return unix.Access(d, unix.W_OK) }},
	{"access_r", false, func(d string) error { return unix.Access(file(d), unix.R_OK) }},
	{bindMount, true, func(d string) error { return unix.Mkdir(filepath.Join(d, "bind", "newdir"), 0o755) }},
}

// prepare creates the files that ops expect in dir.
func prepare(dir string) error {
	for _, d := range []string{"empty", "rmdir", "sub"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, "locked"), 0o555); err != nil {
		return err
	}
	for _, f := range []string{"file", "unlink", "rename", "rename2", "uring1", "uring3"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("data"), 0o644); err != nil {
			return err
		}
	}
	for _, x := range []string{xattrs + "x", xattrs + "y"} {
		// Without support for them, removing one still has to be recorded.
		if err := unix.Setxattr(file(dir), x, []byte("1"), 0); err != nil && err != unix.EOPNOTSUPP {
			return err
		}
	}
	return unix.Mkfifo(filepath.Join(dir, "fifo"), 0o644)
}
