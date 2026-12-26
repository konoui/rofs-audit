// Package uring performs file operations through io_uring, for tests. The kernel
// runs them in a thread of its own, which has another name than the process.
package uring

import (
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ErrUnavailable means that the kernel is too old for the operation, or that
// the administrator or seccomp does not allow io_uring.
var ErrUnavailable = errors.New("not available")

// WorkerName is the name of the kernel thread that works for the thread tid.
func WorkerName(tid uint32) string { return fmt.Sprintf("iou-wrk-%d", tid) }

// From linux/io_uring.h.
const (
	opOpenat2   = 28
	opRenameat  = 35
	opUnlinkat  = 36
	opMkdirat   = 37
	opSymlinkat = 38
	opLinkat    = 39
	opFsetxattr = 41
	opSetxattr  = 42

	sqeAsync    = 1 << 4 // always use a kernel thread
	getEvents   = 1 << 0
	offsetSQ    = 0
	offsetCQ    = 0x8000000
	offsetSQEs  = 0x10000000
	sizeofSQE   = 64
	sizeofCQE   = 16
	offsetCQRes = 8
)

type params struct {
	sqEntries, cqEntries, flags, threadCPU, threadIdle, features, wqFD uint32
	_                                                                  [3]uint32
	sq                                                                 struct {
		head, tail, mask, entries, flags, dropped, array, _ uint32
		_                                                   uint64
	}
	cq struct {
		head, tail, mask, entries, overflow, cqes, flags, _ uint32
		_                                                   uint64
	}
}

// request holds the fields of struct io_uring_sqe that are used here.
type request struct {
	op                 uint8
	fd                 int32
	addr, addr2, addr3 unsafe.Pointer
	len                uint32
}

// OpenWrite opens a file for writing and closes it. Unless async is set, the
// kernel may do it without a thread.
func OpenWrite(path string, async bool) error {
	how := &unix.OpenHow{Flags: unix.O_WRONLY | unix.O_CLOEXEC}
	fd, err := submit(request{op: opOpenat2, fd: unix.AT_FDCWD, addr: cstr(path), addr2: unsafe.Pointer(how), len: unix.SizeofOpenHow}, async)
	if err != nil {
		return err
	}
	return unix.Close(fd)
}

func Mkdir(path string) error {
	return do(request{op: opMkdirat, fd: unix.AT_FDCWD, addr: cstr(path), len: 0o755})
}

func Unlink(path string) error {
	return do(request{op: opUnlinkat, fd: unix.AT_FDCWD, addr: cstr(path)})
}

func Symlink(target, path string) error {
	return do(request{op: opSymlinkat, fd: unix.AT_FDCWD, addr: cstr(target), addr2: cstr(path)})
}

func Rename(from, to string) error {
	cwd := int32(unix.AT_FDCWD)
	return do(request{op: opRenameat, fd: cwd, addr: cstr(from), addr2: cstr(to), len: uint32(cwd)})
}

func Link(from, to string) error {
	cwd := int32(unix.AT_FDCWD)
	return do(request{op: opLinkat, fd: cwd, addr: cstr(from), addr2: cstr(to), len: uint32(cwd)})
}

// Setxattr needs Linux 5.19.
func Setxattr(path, name, value string) error {
	return setxattr(request{op: opSetxattr, addr: cstr(name), addr2: cstr(value), addr3: cstr(path), len: uint32(len(value))})
}

// Fsetxattr needs Linux 5.19.
func Fsetxattr(fd int, name, value string) error {
	return setxattr(request{op: opFsetxattr, fd: int32(fd), addr: cstr(name), addr2: cstr(value), len: uint32(len(value))})
}

func setxattr(r request) error {
	err := do(r)
	if err == unix.EINVAL {
		return ErrUnavailable
	}
	return err
}

// cstr expects a string without zero bytes.
func cstr(s string) unsafe.Pointer { return unsafe.Pointer(&append([]byte(s), 0)[0]) }

func do(r request) error {
	_, err := submit(r, true)
	return err
}

// submit runs one request in a ring of its own and returns its result.
func submit(r request, async bool) (int, error) {
	var p params
	ring, _, e := unix.Syscall(unix.SYS_IO_URING_SETUP, 1, uintptr(unsafe.Pointer(&p)), 0)
	if e != 0 {
		return 0, ErrUnavailable
	}
	fd := int(ring)
	defer unix.Close(fd)

	mmap := func(offset int64, size uint32) ([]byte, error) {
		b, err := unix.Mmap(fd, offset, int(size), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED|unix.MAP_POPULATE)
		if err != nil {
			return nil, fmt.Errorf("map io_uring: %w", err)
		}
		return b, nil
	}
	sq, err := mmap(offsetSQ, p.sq.array+4*p.sqEntries)
	if err != nil {
		return 0, err
	}
	defer unix.Munmap(sq)
	cq, err := mmap(offsetCQ, p.cq.cqes+sizeofCQE*p.cqEntries)
	if err != nil {
		return 0, err
	}
	defer unix.Munmap(cq)
	sqe, err := mmap(offsetSQEs, sizeofSQE*p.sqEntries)
	if err != nil {
		return 0, err
	}
	defer unix.Munmap(sqe)

	var pin runtime.Pinner // the kernel gets the addresses as numbers
	defer pin.Unpin()
	for offset, addr := range map[int]unsafe.Pointer{8: r.addr2, 16: r.addr, 48: r.addr3} {
		if addr != nil {
			pin.Pin(addr)
			binary.LittleEndian.PutUint64(sqe[offset:], uint64(uintptr(addr)))
		}
	}
	sqe[0] = r.op
	if async {
		sqe[1] = sqeAsync
	}
	binary.LittleEndian.PutUint32(sqe[4:], uint32(r.fd))
	binary.LittleEndian.PutUint32(sqe[24:], r.len)

	// The only entry is number 0, as the array already says. The system call
	// orders these writes before the kernel's reads.
	binary.LittleEndian.PutUint32(sq[p.sq.tail:], 1)
	for {
		_, _, e := unix.Syscall6(unix.SYS_IO_URING_ENTER, ring, 1, 1, getEvents, 0, 0)
		if e != 0 && e != unix.EINTR {
			return 0, e
		}
		if binary.LittleEndian.Uint32(cq[p.cq.tail:]) == 1 {
			break
		}
	}
	res := int32(binary.LittleEndian.Uint32(cq[p.cq.cqes+offsetCQRes:]))
	if res < 0 {
		return 0, unix.Errno(-res)
	}
	return int(res), nil
}
