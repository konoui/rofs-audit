# rofs-audit

rofs-audit lists the file operations in your containers that would fail with `EROFS`
if their root filesystem were read-only. It observes them with eBPF while the
containers run normally. Nothing is blocked or changed.

A read-only root filesystem keeps an attacker who gets into a container from
modifying its programs and configuration. It is hard to be sure that an application
will still work with it, though, because some files are only written at startup, on
errors or in rarely used features. rofs-audit lists the writes that happen, so that you
can move them to a volume first.

The setting is called `readOnlyRootFilesystem` in Kubernetes,
`readonlyRootFilesystem` in Amazon ECS and `--read-only` in Docker.

```console
$ sudo ./rofs-audit run
Self-test passed. Auditing; start the containers now.
CONTAINER     HOSTNAME  PID  PROCESS   EXECUTABLE    PARENT    OPERATION  PATH           COUNT
0123456789ab  web-1     131  busybox   /bin/busybox  start.sh  chmod      /etc/app.conf  1
0123456789ab  web-1     129  start.sh  /bin/busybox  sh        openat     /etc/app.conf  1
0123456789ab  web-1     130  busybox   /bin/busybox  start.sh  mkdir      /tmp/cache     1
^C

VIOLATIONS: the operations above would fail on a read-only root filesystem. Check whether the application can do without them, or give them a writable volume.
```

## Requirements

- Linux 5.15 to 7.4 with BTF; on arm64, 6.4 or later
- A kernel built without LTO, and a readable kernel configuration
  (`/proc/config.gz` or `/boot/config-*`) to confirm it
- cgroup v2, to tell containers from the container runtime
- Root privileges

If the kernel lacks a required feature, rofs-audit exits with an error. On later
versions it prints a warning, because it could miss operations that are new there.

It is tested with Docker and with Kubernetes (containerd with runc and crun), on x86-64
and arm64. Other container runtimes are untested.

## Installation

The container image is `ghcr.io/konoui/rofs-audit`. The
[releases](https://github.com/konoui/rofs-audit/releases) have binaries, for x86-64
(`amd64`) and `arm64`:

```sh
curl -fsSL https://github.com/konoui/rofs-audit/releases/latest/download/rofs-audit-linux-amd64.tar.gz | tar xz rofs-audit
```

To build it, Go 1.25 or later is required. The compiled eBPF programs are in the
repository, so clang is not needed.

```sh
git clone https://github.com/konoui/rofs-audit
cd rofs-audit
CGO_ENABLED=0 GOOS=linux go build ./cmd/rofs-audit
```

## Usage

### `rofs-audit check`

Runs the full self-test and prints the result of each operation. Use it to find out
whether a kernel can be audited. It takes no options and exits with 0 or 2.

```sh
sudo ./rofs-audit check
```

### `rofs-audit run`

Runs the self-test, then audits until Ctrl-C (or `SIGTERM`). Violations are printed while
it runs, the result at the end.
Start it before the containers.

| Option | Description |
|---|---|
| `--duration <time>` | Stop after this long, for example `30m` or `1h`. Default: until interrupted |
| `--container <text>` | Only report containers whose ID or hostname contains this text. Operations that cannot be assigned to a container are still reported |
| `--sidecar` | Only audit the Kubernetes pod or ECS task that rofs-audit runs in |
| `--json` | Print the report as JSON, one object per line |
| `--flush-interval <time>` | Print new violations this often. Default: `5s`, at least `1s` |
| `--flush-size <number>` | Print them earlier if there are this many new operations. Default: 1000 |
| `--selftest-dir <dir>` | Writable directory for the self-test, for example on an `emptyDir` volume. Default: chosen automatically |

```sh
sudo ./rofs-audit run --duration 1h --json > report.json
sudo ./rofs-audit run --container 0123abcd
```

With `--json`, each violation is one line. The last line has a `verdict`, which is
`clean`, `violations` or `incomplete`. If it is missing, the audit did not finish.

### Running in a container

Start it with a read-only root filesystem and only the privileges that it needs:

```sh
docker run --rm --read-only --network none --cap-drop ALL --cap-add BPF --cap-add PERFMON \
  --security-opt no-new-privileges ghcr.io/konoui/rofs-audit run
```

[compose.yaml](compose.yaml) runs a binary in the current directory instead:

```sh
docker compose run --rm rofs-audit
docker compose run --rm rofs-audit run --duration 1h
docker compose run --rm check
```

If the host has no `/proc/config.gz`, add `-v /boot:/boot:ro` after `--rm`.

`run` needs 128 MB of memory. `check` needs `CAP_SYS_ADMIN` because it mounts
filesystems. compose.yaml turns seccomp off for rofs-audit so that the self-test can
use io_uring, which it skips otherwise. The audited containers need no changes.

One rofs-audit per host audits all of its containers. To audit a single pod or ECS
task, run it there as a sidecar with `--sidecar`. In both cases, start it before the
containers. `rofs-audit ready` exits with 0 once the audit is running and can be used
as a startup probe or health check. The host's PID and cgroup namespaces are not needed.

### Running in Kubernetes

- [examples/daemonset.yaml](examples/daemonset.yaml) audits every container on each
  node.
- [examples/sidecar.yaml](examples/sidecar.yaml) audits a single pod. It needs
  Kubernetes 1.29 or later.

The report is in the log of rofs-audit, which is deleted with its pod. Each example says
how to read it.

### Reading the report

Repeated operations are combined into one line. `PID` is the host PID of the first
process that performed the operation, and `PROCESS` is its thread name. In
Kubernetes, `HOSTNAME` is usually the name of the pod. `COUNT` is how often the operation
had happened when the line was printed. For writes to a file, this is the number of times
it was opened, not the number of writes.

If an application uses more than 100 names in a directory, or 1000 including the
directories below it, the others are combined into one line, for example `/tmp/*`.

The report contains file paths and process names, but no file contents or
command-line arguments.

If no matching container is found, a warning is printed to standard error. The exit
code does not change.

### Exit codes

| Exit code | Meaning |
|---|---|
| 0 | No violations, or `check` passed |
| 1 | Violations found |
| 2 | The audit could not run, or events were lost and the result is incomplete |

## How it works

The eBPF programs are attached to the kernel functions that check whether a mount
is writable. Operations on the root filesystems of containers are recorded, writes to
volumes are not. The container runtime's own operations are counted separately.

Before each audit, a self-test performs about 50 operations. If rofs-audit does not
record one that a read-only root filesystem refuses, the audit does not start.

[docs/design.md](docs/design.md) describes the hooks and their assumptions.

## Limitations

- Containers with their own kernel, as with gVisor or Kata Containers, are not audited,
  and the result can still be `CLEAN`.
- Only operations during the audit are reported. A file that was opened for writing
  before it started is missed, and so is a monthly job that does not run meanwhile.
- On kernels running with `preempt=full`, heavy writes anywhere on the host can make
  the result `INCOMPLETE`. If that happens and the kernel offers it, switch to
  `voluntary` during the audit:
  `echo voluntary | sudo tee /sys/kernel/debug/sched/preempt`.
- The path can be missing for operations through io_uring.

## Development

The unit tests need Linux: `go test ./...`. To test the eBPF programs against the
running kernel, use `sudo ./rofs-audit check`. The scripts in [test](test) need Docker
and `./rofs-audit` for Linux. Each one says at the top what it tests. `compare.sh` compares
the report with containers that have a read-only root filesystem, and `kernel.sh` does the
same on another kernel in a virtual machine.

After changing `bpf/audit.bpf.c`, run `bpf/build.sh` and commit the new
`internal/probe/audit_*.o`. It needs Docker and builds the same files on every
machine.

When reporting a problem, include the output of `uname -r` and `rofs-audit check`.

## License

[MIT](LICENSE). The eBPF program in `bpf/` is available under MIT or GPL-2.0.
