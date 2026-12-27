# Design

## Claim

> If an audit ends with `CLEAN`, nothing that ran during it would have failed
> with `EROFS` had the container's root mount been read-only.

This holds if the four conditions below hold. Opening a file for writing is what
fails, not the writes that follow. A file that was opened before the audit is
therefore not reported, and the claim is only useful for containers created
during the audit.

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
| `statfs`, `/proc/*/mounts` | the flag is visible, nothing fails | **out of scope** |
| mount and remount, nfsd, creating an overlayfs | needs privileges | **out of scope** |

The last two hooks run after the check rather than at it. Between the check and
the hook an operation can only fail for a reason that also applies without the
read-only flag.

Several operations fail with `EROFS` on a read-only mount although they also fail
on a writable one, for example `unlink` of a missing file (`ENOENT`). They are
reported, because an application may tolerate one error and not the other.

The table comes from a search of the kernel source. `tools/kernelcheck` repeats
the search and fails if it finds a place that is not in
[reviewed.txt](../tools/kernelcheck/reviewed.txt), or if a hooked function has
other arguments or is called from its own file. It also fails if the source of a
function has changed in which a check and a hook follow each other:

```sh
git clone --depth 1 --filter=blob:none --sparse -b v6.18 https://github.com/torvalds/linux
git -C linux sparse-checkout set fs include ipc kernel mm security block init io_uring lib net rust virt
go run ./tools/kernelcheck linux
```

It accepts Linux 5.15, 6.1, 6.6, 6.8, 6.12, 6.18, 6.19 and 7.0 to 7.3. It rejects
7.4, where `security_inode_permission()` has a new first argument that the eBPF
program does not handle yet.

It also lists the callers of the hooks. The audit records what they do, but a new one
that applications can reach should be added to the self-test.

The tool finds changes, it does not judge them: a new place has to be read and
added to the list with a reason. It cannot see a check that uses none of the
names it searches for. For the kernel of a distribution, run it on that
distribution's source.

`check` and `run` print a warning on versions that are newer than the last one
reviewed, which is set in `cmd/rofs-audit/kernel.go`. The self-test cannot replace
the review, because it only knows the operations that existed when it was written.

### 2. No call bypasses a hook

The hooked functions are defined in a different source file from their callers.
Without link-time optimization the compiler cannot copy them into a caller, so
every call reaches the function's entry. `CONFIG_LTO_NONE` is read from the
running kernel; without it the audit does not start.

### 3. The filter errs towards reporting

Any overlayfs mount counts, not only the process's current root. This includes
bind mounts of the root filesystem and processes in a `chroot`. On other filesystems,
as with the btrfs, zfs or vfs storage driver, only the mount that is the process's root
counts, unless it is the root directory of the host. Device nodes, FIFOs and sockets are
skipped where the kernel skips them too.

Container runtimes mount a few files from the host, and make them read-only together with
the root: `/etc/hosts`, `/etc/hostname`, `/etc/resolv.conf` and, with Podman and CRI-O,
`/run/.containerenv`. In a container with a writable root, the kernel knows no difference
between them and a volume. They are therefore recognized by the name of the file on the
host. Kubernetes leaves `/etc/hosts` writable, and there the file has another name. The
tests compare the mounts of a container with and without a read-only root filesystem, and
fail if Docker or containerd changes one that is not in the list.

The kernel calls `mnt_want_write()` before it looks up the name. An operation is
therefore recorded first and taken back if it turns out that there was nothing to
write: `mkdir` returned `EEXIST`, or `open` found an existing file that is on a volume, or
that it neither writes to nor truncates. If this cannot be confirmed for exactly this
operation, it is reported.

Two groups of events are set aside and counted separately. In both, the process does
not write to an overlayfs that is its root:

- The container runtime or one of its hooks preparing a container, which they also do
  when the root will be read-only. Such a process has its own mount namespace, but
  it and its parents still have the root directory of the runtime, and the runtime is
  not in the container's cgroup.
- A process whose cgroup is known and is not a container's, such as `dockerd`
  creating `/etc/hosts`. If the cgroup cannot be determined, the event is reported.

There is one exception that is missed, because it looks like the first group: the first
process of a privileged container enters the host's mount namespace, creates a new one
there, and writes to its container through a file descriptor that it opened before.

The eBPF program reads the names of the cgroup and its parents when the operation
happens. rofs-audit therefore needs no access to the host's cgroups or processes, and
containers that exit at once are identified, too.

With `--sidecar`, the program returns early for tasks outside of the parent of
rofs-audit's own container cgroup, which is the pod or ECS task. rofs-audit exits
with an error if it is not in such a cgroup.

### 4. No event is lost

A repeated operation is sent to user space only once. Operations that other
processes perform during the self-test are therefore kept for the report.

A full event buffer and skipped hook calls are both counted by the kernel. If
either count is not zero, the result is `INCOMPLETE` and the exit code is 2.

The kernel skips a hook if a task is preempted inside it and another task on the
same CPU reaches the same hook. With `preempt=full` and a very high write rate
this is common, and the audit then ends as `INCOMPLETE`.

## Self-test

The conditions are the argument; the self-test tries to refute it. Passing does not
prove the claim, but a single missed operation disproves it for that kernel, and the
audit stops. There are two variants:

- The **full** test runs each operation on a read-only overlayfs, to learn what the
  kernel does, and on a writable one with the audit attached. It has to mount both
  and make them its root, which needs `CAP_SYS_ADMIN` and `CAP_SYS_CHROOT`.
- The **light** test only runs the operations on the writable root filesystem of its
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

The operations cover the callers of the hooks that an application can reach.
Operations that the kernel or seccomp does not offer, such as io_uring with Docker's
default profile, are skipped, and `run` names them. They are still recorded if an
audited container uses them.

Both notice a hook that does not fire or that misreads its arguments: disabling any
one of the four hooks makes both fail. Only the full test covers bind mounts and
notices if a kernel starts to refuse an operation that is not refused today.

## Known over-reporting

Some operations that fail on any mount are reported although the error would be the
same, for example `symlink` to a name that exists (`EEXIST`) or opening a missing file
for writing without `O_CREAT` (`ENOENT`).

`access(W_OK)` on a volume is reported if the volume is on the same filesystem as the
root of the container. This is not possible with overlayfs.

`open` with `O_CREAT` through a symbolic link is reported if both the link and an existing
file that it leads to are in directories of the root filesystem.

Writes to a volume that is a single file are reported if that file is called `hosts`,
`hostname`, `resolv.conf` or `.containerenv` on the host, and so is `access(W_OK)` on any
file with such a name.

## Limits of the path column

The path is the one the application passed, combined with its working directory.
Symbolic links are not resolved, components longer than 63 bytes are cut, and it can
be empty for io_uring. For 32-bit programs, the name of the operation can be wrong,
too. The operation is reported in any case.
