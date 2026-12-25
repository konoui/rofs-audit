package selftest

import (
	"encoding/binary"
	"fmt"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// uringWorker is how the kernel names the threads that run io_uring requests.
const uringWorker = "iou-wrk-"

// From linux/io_uring.h.
const (
	opOpenat2   = 28
	sqeAsync    = 1 << 4 // hand the request to a kernel thread
	getEvents   = 1 << 0
	offsetSQ    = 0
	offsetCQ    = 0x8000000
	offsetSQEs  = 0x10000000
	sizeofSQE   = 64
	sizeofCQE   = 16
	offsetCQRes = 8
)

type uringParams struct {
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

// uringOpen opens a file for writing through io_uring. The kernel does this in
// a thread of its own, which has another name than the process.
func uringOpen(dir string) error {
	var params uringParams
	ring, _, e := unix.Syscall(unix.SYS_IO_URING_SETUP, 1, uintptr(unsafe.Pointer(&params)), 0)
	if e != 0 {
		return errUnavailable // too old, disabled by the administrator or by seccomp
	}
	fd := int(ring)
	defer unix.Close(fd)

	mmap := func(offset int64, size uint32) ([]byte, error) {
		return unix.Mmap(fd, offset, int(size), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED|unix.MAP_POPULATE)
	}
	sq, err := mmap(offsetSQ, params.sq.array+4*params.sqEntries)
	if err != nil {
		return fmt.Errorf("map io_uring: %w", err)
	}
	defer unix.Munmap(sq)
	cq, err := mmap(offsetCQ, params.cq.cqes+sizeofCQE*params.cqEntries)
	if err != nil {
		return fmt.Errorf("map io_uring: %w", err)
	}
	defer unix.Munmap(cq)
	sqe, err := mmap(offsetSQEs, sizeofSQE*params.sqEntries)
	if err != nil {
		return fmt.Errorf("map io_uring: %w", err)
	}
	defer unix.Munmap(sqe)

	path, err := unix.BytePtrFromString(filepath.Join(dir, "file"))
	if err != nil {
		return err
	}
	how := &unix.OpenHow{Flags: unix.O_WRONLY | unix.O_CLOEXEC}
	var pin runtime.Pinner // the kernel gets the addresses as numbers
	defer pin.Unpin()
	pin.Pin(path)
	pin.Pin(how)

	cwd := int32(unix.AT_FDCWD)
	sqe[0], sqe[1] = opOpenat2, sqeAsync
	binary.LittleEndian.PutUint32(sqe[4:], uint32(cwd))
	binary.LittleEndian.PutUint64(sqe[8:], uint64(uintptr(unsafe.Pointer(how))))
	binary.LittleEndian.PutUint64(sqe[16:], uint64(uintptr(unsafe.Pointer(path))))
	binary.LittleEndian.PutUint32(sqe[24:], unix.SizeofOpenHow)

	// The only entry is number 0, as the array already says. The system call
	// orders these writes before the kernel's reads.
	binary.LittleEndian.PutUint32(sq[params.sq.tail:], 1)
	if _, _, e := unix.Syscall6(unix.SYS_IO_URING_ENTER, ring, 1, 1, getEvents, 0, 0); e != 0 {
		return e
	}
	if binary.LittleEndian.Uint32(cq[params.cq.tail:]) != 1 {
		return fmt.Errorf("io_uring did not complete the request")
	}
	res := int32(binary.LittleEndian.Uint32(cq[params.cq.cqes+offsetCQRes:]))
	if res < 0 {
		return unix.Errno(-res)
	}
	return unix.Close(int(res))
}
