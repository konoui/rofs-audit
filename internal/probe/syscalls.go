package probe

import "golang.org/x/sys/unix"

// syscallInfo names a syscall and says which of its arguments (1-based, 0 for
// none) hold the path and the directory or file descriptor.
//
// The table only makes reports readable. An entry missing here never hides an
// operation; it is reported by number and without a path.
type syscallInfo struct {
	name        string
	path, dirfd uint8
}

var syscallTable = map[uint32]syscallInfo{
	unix.SYS_OPENAT: {"openat", 2, 1}, unix.SYS_OPENAT2: {"openat2", 2, 1},
	unix.SYS_MKDIRAT: {"mkdirat", 2, 1}, unix.SYS_MKNODAT: {"mknodat", 2, 1},
	unix.SYS_UNLINKAT: {"unlinkat", 2, 1}, unix.SYS_RENAMEAT: {"renameat", 2, 1},
	unix.SYS_RENAMEAT2: {"renameat2", 2, 1}, unix.SYS_LINKAT: {"linkat", 4, 3},
	unix.SYS_SYMLINKAT: {"symlinkat", 3, 2}, unix.SYS_TRUNCATE: {"truncate", 1, 0},
	unix.SYS_FCHMOD: {"fchmod", 0, 1}, unix.SYS_FCHMODAT: {"fchmodat", 2, 1},
	unix.SYS_FCHMODAT2: {"fchmodat2", 2, 1}, unix.SYS_FCHOWNAT: {"fchownat", 2, 1},
	unix.SYS_FCHOWN: {"fchown", 0, 1}, unix.SYS_UTIMENSAT: {"utimensat", 2, 1},
	unix.SYS_FACCESSAT: {"faccessat", 2, 1}, unix.SYS_FACCESSAT2: {"faccessat2", 2, 1},
	unix.SYS_SETXATTR: {"setxattr", 1, 0}, unix.SYS_LSETXATTR: {"lsetxattr", 1, 0},
	unix.SYS_REMOVEXATTR: {"removexattr", 1, 0}, unix.SYS_LREMOVEXATTR: {"lremovexattr", 1, 0},
	unix.SYS_FSETXATTR: {"fsetxattr", 0, 1}, unix.SYS_FREMOVEXATTR: {"fremovexattr", 0, 1},
	unix.SYS_IOCTL: {"ioctl", 0, 1}, unix.SYS_BIND: {"bind", 0, 0},
	469:                     {"file_setattr", 2, 1},
	unix.SYS_IO_URING_ENTER: {"io_uring_enter", 0, 0},
}
