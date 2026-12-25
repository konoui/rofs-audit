# rofs-audit

rofs-audit lists the file operations in your containers that would fail with
`EROFS` if you set `readOnlyRootFilesystem: true`. It observes them with eBPF
while the containers run normally. Nothing is blocked or changed.

```console
$ sudo ./rofs-audit run
Self-test passed. Auditing; start the containers now.
^C
CONTAINER     PID  PROCESS   EXECUTABLE    PARENT    OPERATION  PATH           COUNT
0123456789ab  131  busybox   /bin/busybox  start.sh  chmod      /etc/app.conf  1
0123456789ab  129  start.sh  /bin/busybox  sh        openat     /etc/app.conf  1
0123456789ab  130  busybox   /bin/busybox  start.sh  mkdir      /tmp/cache     1

VIOLATIONS: the operations above need a writable volume or a change before readOnlyRootFilesystem is enabled.
```

## Requirements

- Linux 5.15 to 7.3 with BTF; on arm64, 6.4 or later
- A kernel built without LTO, and a readable kernel configuration
  (`/proc/config.gz` or `/boot/config-*`) to confirm it
- Containers with an overlayfs root filesystem
- cgroup v2, to show container IDs
- Root privileges

If the kernel lacks a required feature, rofs-audit exits with an error.

It is tested with Docker (runc) on Ubuntu 24.04, on x86-64 and arm64. Other
container runtimes are untested.

AWS Fargate does not allow eBPF. Audit the same image on another host instead.

## Build

Go 1.25 or later is required. The compiled eBPF programs are in the repository,
so clang is not needed.

```sh
git clone https://github.com/konoui/rofs-audit
cd rofs-audit
CGO_ENABLED=0 GOOS=linux go build ./cmd/rofs-audit
```

## Usage

### `rofs-audit check`

Runs the self-test and prints the result of each operation. Use it to find out
whether a kernel can be audited. It takes no options and exits with 0 or 2.

```sh
sudo ./rofs-audit check
```

### `rofs-audit run`

Runs the self-test, then audits until Ctrl-C (or `SIGTERM`) and prints the report.
Start it before the containers. Files that a container already had open are not
reported, even if it keeps writing to them.

| Option | Description |
|---|---|
| `--duration <time>` | Stop after this long, for example `30m` or `1h`. Default: until interrupted |
| `--container <text>` | Only report containers whose ID contains this text. Operations that cannot be assigned to a container are still reported |
| `--json` | Print the report as JSON |

```sh
sudo ./rofs-audit run --duration 1h --json > report.json
sudo ./rofs-audit run --container 0123abcd
```

In the JSON report, `verdict` is `clean`, `violations` or `incomplete`, and
`violations` lists the operations.

### `rofs-audit version`

Prints the version.

### Running in a container

The container needs full privileges, the host's cgroup namespace and, if
`/proc/config.gz` does not exist, the host's `/boot`. `--pid=host` is not needed.

```sh
docker run --rm -it --privileged --cgroupns=host \
  -v "$PWD/rofs-audit:/rofs-audit:ro" -v /boot:/boot:ro \
  alpine /rofs-audit run
```

### Reading the report

Repeated operations are combined into one line. `PID` is the host PID of the first
process that performed the operation, and `PROCESS` is its thread name. For writes
to a file, `COUNT` is the number of times it was opened, not the number of writes.

The report contains file paths and process names, but no file contents or
command-line arguments.

If no matching container is found when the audit starts or ends, a warning is
printed to standard error. The exit code does not change.

### Exit codes

| Exit code | Meaning |
|---|---|
| 0 | No violations, or `check` passed |
| 1 | Violations found |
| 2 | The audit could not run, or events were lost and the result is incomplete |

## How it works

The eBPF programs are attached to the kernel functions that check whether a mount
is writable. Operations on overlayfs are recorded; writes to volumes on other
filesystems are not. The container runtime's own operations are counted separately.

Before each audit, a self-test runs about 40 operations on a read-only overlayfs
mount and on a writable one. If the read-only mount refuses an operation that
rofs-audit did not record, the audit does not start.

[docs/design.md](docs/design.md) describes the hooks and their assumptions.

## Limitations

- Only code that runs during the audit is covered. A monthly job has to run while
  the audit is active.
- Files opened for writing before the audit started are not reported. The result is
  only complete for containers started during the audit.
- Applications that check for a read-only mount themselves, through `statvfs` or
  `/proc/mounts`, may behave differently without appearing in the report.
- A few operations that succeed on a read-only mount are reported too, such as
  opening an existing file for reading with `O_CREAT`.
- On kernels running with `preempt=full`, heavy writes anywhere on the host can make
  the result `INCOMPLETE`. If that happens and the kernel offers it, switch to
  `voluntary` during the audit:
  `echo voluntary | sudo tee /sys/kernel/debug/sched/preempt`.
- Paths are shown as the application passed them, without resolving symbolic links.
  They can be missing, for example for io_uring.

## Development

The unit tests need Linux: `go test ./...`. To test the eBPF programs against the
running kernel, use `sudo ./rofs-audit check`.

Bug reports and pull requests are welcome. For a kernel problem, include the
output of `uname -r` and `rofs-audit check`.

## License

[MIT](LICENSE). The eBPF program in `bpf/` is available under MIT or GPL-2.0.
