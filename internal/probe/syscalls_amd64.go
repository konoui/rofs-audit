package probe

import "golang.org/x/sys/unix"

// Syscalls that newer architectures replaced with their *at() variants.
func init() {
	for nr, s := range map[uint32]syscallInfo{
		unix.SYS_OPEN: {"open", 1, 0}, unix.SYS_CREAT: {"creat", 1, 0},
		unix.SYS_MKDIR: {"mkdir", 1, 0}, unix.SYS_MKNOD: {"mknod", 1, 0},
		unix.SYS_RMDIR: {"rmdir", 1, 0}, unix.SYS_UNLINK: {"unlink", 1, 0},
		unix.SYS_RENAME: {"rename", 1, 0}, unix.SYS_LINK: {"link", 2, 0},
		unix.SYS_SYMLINK: {"symlink", 2, 0}, unix.SYS_CHMOD: {"chmod", 1, 0},
		unix.SYS_CHOWN: {"chown", 1, 0}, unix.SYS_LCHOWN: {"lchown", 1, 0},
		unix.SYS_UTIME: {"utime", 1, 0}, unix.SYS_UTIMES: {"utimes", 1, 0},
		unix.SYS_FUTIMESAT: {"futimesat", 2, 1}, unix.SYS_ACCESS: {"access", 1, 0},
	} {
		syscallTable[nr] = s
	}
}
