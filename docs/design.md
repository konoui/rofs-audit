# Design

## What `CLEAN` means

If an audit ends with `CLEAN`, no operation during it would have failed with `EROFS`
on a read-only root filesystem. This depends on the four conditions below. The exceptions
are under [Known misses](#known-misses).

The audit relies on `EROFS` being the only difference that a read-only root filesystem makes
to the result of a file operation. `test/compare.sh` checks this.

The kernel checks the mount when a file is opened for writing, but not at each write. There
is therefore no hook for writes, and a file that was opened before the audit is not reported.

### 1. The hooks cover every place where the mount flag matters

A read-only root filesystem is a mount with `MNT_READONLY`. The flag is read,
directly or through `__mnt_is_readonly()`, by:

| Reader | Effect on an application | Covered by |
|---|---|---|
| `mnt_want_write()` | create, delete, rename, chmod, ... fail | hook `mnt_want_write` |
| `mnt_want_write_file()` | fchown, fsetxattr, ... fail | hook `mnt_want_write_file` |
| write access taken in `do_dentry_open()` | open for writing fails | hook `security_file_open` |
| `faccessat()` | `access(W_OK)` fails | hook `security_inode_permission` |
| `touch_atime()`, `file_update_time()` | none, the error is discarded | not needed |
| `statfs`, `/proc/*/mounts` | the flag is visible, nothing fails | out of scope |
| mount and remount, nfsd, creating an overlayfs | needs privileges | out of scope |

`security_file_open` runs shortly after the check and `security_inode_permission`
shortly before it. Anything else that fails between the two also fails without the
read-only flag.

Several operations fail with `EROFS` on a read-only mount although they also fail
on a writable one, for example `unlink` of a missing file (`ENOENT`). They are
reported, because an application may tolerate one error and not the other.

The table comes from a search of the kernel source. `tools/kernelcheck` repeats the search
and compares the result with [reviewed.txt](../tools/kernelcheck/reviewed.txt):

```sh
tools/kernelcheck/fetch.sh v6.18 linux
go run ./tools/kernelcheck linux
```

It accepts Linux 5.15, 6.1, 6.6, 6.8, 6.12, 6.18, 6.19 and 7.0 to 7.4. It fails if another
place reads the flag, if one outside of drivers and single filesystems returns `EROFS` or
calls a hooked function, if a hooked function has other arguments, or if a function has
changed in which the order of a check and a hook matters. Conditions 2 and 3 say what else
it checks.

A new place has to be reviewed by hand and added to the list with a reason. A check
that uses none of the names that the tool searches for is not found. For the kernel
of a distribution, run it on that distribution's source. `fetch.sh` leaves out some
directories, such as the drivers, and the tool prints which ones it has not checked. To
include them, run it on the whole archive from kernel.org.

`check` and `run` print a warning on versions that are newer than the last one
reviewed, which is set in `cmd/rofs-audit/kernel.go`. There is no warning for a version in
between that is not in the list above, or for what a distribution has changed. The self-test
does not cover operations that were added to the kernel later.

### 2. No call bypasses a hook

The hooked functions are defined in a different source file from their callers, which
`tools/kernelcheck` checks. Without link-time optimization the compiler cannot copy them
into a caller, so every call reaches the function's entry. In all reviewed versions, only
Clang can build the kernel with it. Unless `/proc/version` names GCC, `CONFIG_LTO_NONE` is
read from the configuration of the running kernel; without it the audit does not start.

The exception is `filename_create()`, which is only called in its own file. The hooks there
only take records back (see condition 3). If the compiler has copied or changed the
function, more is reported, but nothing is missed.

### 3. In doubt, an operation is reported

Any overlayfs mount counts, not only the process's current root. This includes
bind mounts of the root filesystem and processes in a `chroot`. On other filesystems,
as with the btrfs, zfs or vfs storage driver, only the mount that is the process's root
counts, unless it is the root directory of the host. Device nodes, FIFOs and sockets are
skipped where the kernel skips them too.

Container runtimes mount a few files from the host, and make them read-only together with
the root: `/etc/hosts`, `/etc/hostname`, `/etc/resolv.conf` and, with Podman and CRI-O,
`/run/.containerenv`. In a container with a writable root, the kernel does not distinguish
them from a volume. They are therefore recognized by the name of the file on the
host. Kubernetes leaves `/etc/hosts` writable, and there the file has another name. The
tests compare the mounts of a container with and without a read-only root filesystem, and
fail if Docker or containerd changes one that is not in the list.

Most operations are recorded when the kernel calls `mnt_want_write()` or
`mnt_want_write_file()`, which fail on a read-only mount. Most callers then return the error
at once. Two that applications use on a root filesystem go on and look up the name, because
there may be another error to report. Their result can therefore be the same on a read-only
mount, and then the record is taken back:

- `filename_create()`, for `mkdir`, `mknod`, `symlink`, `link` and `bind` of a Unix socket.
  If it fails, for example because the name exists, as with `mkdir -p`, it fails in the same
  way on a read-only mount. If it succeeds, it would have returned `EROFS`.
- `open`. The record is taken back if `security_file_open()` is reached with an existing file
  that is on a volume, or that is neither written to nor truncated, as with the command
  `flock`.

The error that the application gets does not decide this. If the name exists, `mkdir` and
`rename` with `RENAME_NOREPLACE` both fail with `EEXIST`, but on a read-only mount, `rename`
fails with `EROFS`.

To take a record back, the eBPF program remembers the last one of each task. When one of the
two functions begins, for `open` at `alloc_empty_file()`, another hook makes it forget that
record, which belongs to an earlier operation. Otherwise, an operation that does not call
`mnt_want_write()`, such as `mkdir("/")`, would take it back.

No other operation needs this, whatever system call it comes from, also with io_uring.
`tools/kernelcheck` finds every function that goes on after a failed check, also in the code
of single filesystems, and `reviewed.txt` says why the others do not matter. The tool also
fails if `filename_create()` changes, but not if `open` goes on in another way, because that
code changes in almost every version. `check` and `test/compare.sh` cover it on the new
kernel. The other two hooks only record what a read-only mount refuses, apart from the cases
under [Known over-reporting](#known-over-reporting).

Two groups of events are set aside and counted separately. In both, the process does
not write to an overlayfs that is its root:

- The container runtime or one of its hooks preparing a container, which they also do
  when the root will be read-only. Such a process has its own mount namespace, but
  it and its parents still have the root directory of the runtime, and the runtime is
  not in the container's cgroup.
- A process whose cgroup is known and is not a container's, such as `dockerd`
  creating `/etc/hosts`. The cgroup of a container has an ID in its name, as Docker,
  containerd, CRI-O and ECS assign it (see `internal/cgroup`). If the cgroup cannot be
  determined, the event is reported.

The eBPF program reads the names of the cgroup and its parents when the operation
happens. rofs-audit therefore needs no access to the host's cgroups or processes, and
containers that exit at once are identified, too.

With `--sidecar`, the program returns early for tasks outside of the parent of
rofs-audit's own container cgroup, which is the pod or ECS task. rofs-audit exits
with an error if it is not in such a cgroup.

### 4. No event is lost

A repeated operation is sent to user space only once, and counted in the kernel.
Operations that other processes perform during the self-test are therefore kept for the
report. The counters of violations are not needed once these are printed. When they take
up half of the table, the oldest are removed, so that a long audit does not fill it. If
such an operation happens again, it is sent again and recognized as known.

While the audit runs, an operation that is about to be taken back (see condition 3) looks
like a violation. rofs-audit therefore reads how often an operation was started, waits
for a second, and then reads how often it was taken back. If the first number is higher,
at least one was a violation, and it is printed. If the same operation is repeated so fast
that this cannot be decided, it is printed at the end.

A full event buffer and skipped hook calls are both counted by the kernel. If
either count is not zero, the result is `INCOMPLETE` and the exit code is 2.

The kernel skips a hook if a task is preempted inside it and another task on the
same CPU reaches the same hook. With `preempt=full` and a very high write rate
this is common, and the audit then ends as `INCOMPLETE`.

## Self-test

The self-test performs a fixed list of operations and checks that the audit records
them. If one is missed, the audit does not start. There are two variants:

- The full test runs each operation on a read-only overlayfs, to learn what the
  kernel does, and on a writable one with the audit attached. It has to mount both
  and make them its root, which needs `CAP_SYS_ADMIN` and `CAP_SYS_CHROOT`.
- The light test only runs the operations on the writable root filesystem of its
  own container. Which of them a read-only mount refuses comes from a list. If the root
  filesystem is read-only, it uses `/dev/shm` or `/tmp` instead; `--selftest-dir` sets
  another directory. Outside of the root filesystem, the operations of the self-test are
  recorded as an exception, and one more operation on the root filesystem tests the
  filter.

`run` uses the light test in a container that has a writable directory, and the full
test otherwise. `check` always uses the full test and also compares the list with the
kernel.

An operation only passes if the report would include it, too. An event that is
recorded but mistaken for one of the container runtime counts as missed.

The operations cover the callers of the hooks that an application can reach. Other system
calls that lead to the same callers, such as `setxattrat` and `swapon`, are not tested.
Operations that the kernel or seccomp does not offer, such as io_uring with Docker's
default profile, are skipped, and `run` names them. They are still recorded if an
audited container uses them.

Both tests fail if one of the four hooks does not run or reads its arguments incorrectly, or
if an operation takes back the record of an earlier one. Only the full test covers bind
mounts and notices if a kernel refuses an operation that the list says is allowed.

## Known misses

Apart from the [limitations](../README.md#limitations) in the README, these are missed:

- Everything in a container that neither uses overlayfs nor has an ID in the name of its
  cgroup. It is taken for a process of the host and counted as ignored (see condition 3).
- In any container that does not use overlayfs: operations on the root filesystem through
  another mount of it, such as a bind mount of one of its directories. Only the mount that is
  the root of the process counts there (see condition 3).
- In a privileged container: writes of the first process if it enters the host's mount
  namespace, creates a new one there, and uses a file descriptor that it opened before. It
  looks like the container runtime (see condition 3).
- On Linux 5.15 and 6.1 with `preempt=full`: an operation whose record a later one takes
  back. `bpf_task_storage_get()` fails while another task is preempted inside it on the same
  CPU. If this happens when the later operation begins, the record is not forgotten (see
  condition 3). This is known from the source and has not been observed.

## Known over-reporting

An `open` that fails with the same error on any mount is reported if it fails before
`security_file_open()`, for example with `O_CREAT | O_EXCL` if the file exists (`EEXIST`), or
for writing without `O_CREAT` if it does not (`ENOENT`). In a trial, a hook on the result of
`do_filp_open()` took most of these back. It is not used, because it has to decide by the
error, and a mistake there would hide a violation. For example, `EACCES` can mean that a file
could not be created, which becomes `EROFS` on a read-only mount, or that an existing one
could not be opened, which does not change.

If the kernel has no `filename_create()` that can be hooked (see condition 2), the
operations that use it are reported even if the name exists. `check` then shows those that
end in `_exists` as over-reported.

`access(W_OK)` on a volume is reported if the volume is on the same filesystem as the
root of the container. This is not possible with overlayfs.

`access(W_OK)` is reported if a security module such as SELinux denies it, although it then
fails with `EACCES` on any mount. The hook runs before the module decides. One that runs
after it would probably cost more, and the kernel calls this function for every directory of
every path, on the whole host. To reproduce this without SELinux, attach an `fmod_ret`
program to `security_inode_permission()` that returns `-EACCES` to one process if the mask
has `MAY_ACCESS` and `MAY_WRITE`.

`open` with `O_CREAT` through a symbolic link is reported if both the link and an existing
file that it leads to are in directories of the root filesystem.

Writes to a volume that is a single file are reported if the file has the name of one that
container runtimes mount (see condition 3), and so is `access(W_OK)` on any file with such
a name.

## Limits of the path column

The path is the one the application passed, combined with its working directory.
Symbolic links are not resolved, components longer than 63 bytes are cut, and it can
be empty for io_uring. For 32-bit programs, the name of the operation can be wrong,
too. The operation is reported in any case.
