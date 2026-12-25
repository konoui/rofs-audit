package selftest

import (
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/unix"
)

// op is one filesystem operation.
type op struct {
	name string
	run  func(dir string) error
}

func file(dir string) string { return filepath.Join(dir, "file") }

func open(flags int, name string) func(string) error {
	return func(dir string) error {
		fd, err := unix.Open(filepath.Join(dir, name), flags|unix.O_CLOEXEC, 0o644)
		if err == nil {
			unix.Close(fd)
		}
		return err
	}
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

// ops covers each way into the hooked functions, plus operations that must
// stay allowed on a read-only mount (they show over-reporting, if any).
var ops = []op{
	{"read", open(unix.O_RDONLY, "file")},
	{"open_wronly", open(unix.O_WRONLY, "file")},
	{"open_rdwr", open(unix.O_RDWR, "file")},
	{"open_append", open(unix.O_WRONLY|unix.O_APPEND, "file")},
	{"open_trunc", open(unix.O_RDONLY|unix.O_TRUNC, "file")},
	{"open_creat_new", open(unix.O_CREAT|unix.O_WRONLY, "new")},
	{"open_creat_old", open(unix.O_CREAT|unix.O_RDONLY, "file")},
	{"open_tmpfile", open(unix.O_TMPFILE|unix.O_RDWR, ".")},
	{"open_fifo", open(unix.O_RDWR, "fifo")},
	{"openat2", func(d string) error {
		fd, err := unix.Openat2(unix.AT_FDCWD, file(d), &unix.OpenHow{Flags: unix.O_WRONLY})
		if err == nil {
			unix.Close(fd)
		}
		return err
	}},
	{"truncate", func(d string) error { return unix.Truncate(file(d), 1) }},
	{"mkdir", func(d string) error { return unix.Mkdir(filepath.Join(d, "newdir"), 0o755) }},
	{"mkdir_exists", func(d string) error { return unix.Mkdir(filepath.Join(d, "empty"), 0o755) }},
	{"rmdir", func(d string) error { return unix.Rmdir(filepath.Join(d, "rmdir")) }},
	{"mkfifo", func(d string) error { return unix.Mkfifo(filepath.Join(d, "newfifo"), 0o644) }},
	{"unlink", func(d string) error { return unix.Unlink(filepath.Join(d, "unlink")) }},
	{"unlink_missing", func(d string) error { return unix.Unlink(filepath.Join(d, "missing")) }},
	{"rename", func(d string) error { return unix.Rename(filepath.Join(d, "rename"), filepath.Join(d, "renamed")) }},
	{"rename2", func(d string) error {
		return unix.Renameat2(unix.AT_FDCWD, filepath.Join(d, "rename2"), unix.AT_FDCWD, filepath.Join(d, "renamed2"), unix.RENAME_NOREPLACE)
	}},
	{"link", func(d string) error { return unix.Link(file(d), filepath.Join(d, "link")) }},
	{"symlink", func(d string) error { return unix.Symlink("x", filepath.Join(d, "symlink")) }},
	{"unix_bind", func(d string) error {
		fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		return unix.Bind(fd, &unix.SockaddrUnix{Name: filepath.Join(d, "sock")})
	}},
	{"chmod", func(d string) error { return unix.Chmod(file(d), 0o644) }},
	{"fchmod", onFD(func(fd int) error { return unix.Fchmod(fd, 0o644) })},
	{"chown", func(d string) error { return unix.Chown(file(d), 0, 0) }},
	{"lchown", func(d string) error { return unix.Lchown(file(d), 0, 0) }},
	{"fchown", onFD(func(fd int) error { return unix.Fchown(fd, 0, 0) })},
	{"utimensat", func(d string) error { return unix.UtimesNanoAt(unix.AT_FDCWD, file(d), make([]unix.Timespec, 2), 0) }},
	{"futimens", onFD(func(fd int) error {
		var ts [2]unix.Timespec
		if _, _, e := unix.Syscall6(unix.SYS_UTIMENSAT, uintptr(fd), 0, uintptr(unsafe.Pointer(&ts)), 0, 0, 0); e != 0 {
			return e
		}
		return nil
	})},
	{"setxattr", func(d string) error { return unix.Setxattr(file(d), "trusted.a", []byte("1"), 0) }},
	{"fsetxattr", onFD(func(fd int) error { return unix.Fsetxattr(fd, "trusted.b", []byte("1"), 0) })},
	{"removexattr", func(d string) error { return unix.Removexattr(file(d), "trusted.x") }},
	{"fremovexattr", onFD(func(fd int) error { return unix.Fremovexattr(fd, "trusted.y") })},
	{"ioctl_setflags", onFD(func(fd int) error {
		return unix.IoctlSetPointerInt(fd, unix.FS_IOC_SETFLAGS, 0)
	})},
	{"access_w", func(d string) error { return unix.Access(file(d), unix.W_OK) }},
	{"access_w_dir", func(d string) error { return unix.Access(d, unix.W_OK) }},
	{"access_r", func(d string) error { return unix.Access(file(d), unix.R_OK) }},
	{"bind_mount", func(d string) error { return unix.Mkdir(filepath.Join(d, "..", "bind", "newdir"), 0o755) }},
}

// prepare creates the files that ops expect in dir.
func prepare(dir string) error {
	for _, d := range []string{"empty", "rmdir", "sub"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			return err
		}
	}
	for _, f := range []string{"file", "unlink", "rename", "rename2"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("data"), 0o644); err != nil {
			return err
		}
	}
	for _, x := range []string{"trusted.x", "trusted.y"} {
		if err := unix.Setxattr(file(dir), x, []byte("1"), 0); err != nil {
			return err
		}
	}
	return unix.Mkfifo(filepath.Join(dir, "fifo"), 0o644)
}
