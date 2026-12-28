---
name: verify-ebpf-change
description: Verify a change to rofs-audit's eBPF program, its loader, the self-test, or how events are read and reported. Use after editing bpf/audit.bpf.c, internal/probe, internal/selftest or internal/report, and before committing or pushing such a change.
---

# Verify a change to the eBPF program

A missed operation is worse than an extra report: the user turns on a read-only root
filesystem and the application breaks. The scripts below look for both.

Keep a binary from before the change (`git stash` or a worktree) for steps 2 and 6.

1. Build: `bpf/build.sh`, then `CGO_ENABLED=0 GOOS=linux go build ./cmd/rofs-audit`. Commit
   `internal/probe/audit_*.o` with the source. They also change if only comments moved lines.
2. `docker compose run --rm check` and `test/compare.sh`, the latter with several seeds:
   `for seed in 1 2 3 4 5; do SEED=$seed COUNT=2000 test/compare.sh; done`. Run it with
   `ROFS_AUDIT=<old binary>` too if the change is meant to fix something: it has to fail.
3. `test/kernel.sh` on the kernels where something the program reads has changed:
   `ubuntu:22.04 amd64` (5.15, the oldest, with the strictest verifier), `v6.1 amd64`,
   `v7.0 arm64` (another mount below the root), `v7.1 arm64` (`d_alias` moved),
   `amazonlinux:2023` on both architectures (EKS and ECS nodes, no `/proc/config.gz`), and
   the last version in `cmd/rofs-audit/kernel.go`. Three at a time are fine.
4. `test/mutations.sh`. For a new condition in the program, first add a mutation that
   breaks it. "nothing noticed it" means that a test is missing.
5. `test/containers.sh docker compose run --rm -T rofs-audit`, `test/sidecar.sh`,
   `test/long-run.sh`, `test/other-hosts.sh` and `test/kubernetes.sh` (needs kind).
6. `test/overhead.sh <old binary>`, with nothing else running.

If only `internal/report` or the reading of events changed, steps 3, 4 and 6 are not needed.
Instead, compare the lost operations and the memory with the old binary under load: several
containers that create new files at full speed, and several that write to the same 5,000 files
again and again. The event buffer only has room for less than 0.1 seconds at that rate, so
`Add` in `internal/report` must never wait.

## Judging the output of compare.sh

- `MISSED`: always a bug. Never add an exception for it.
- `WRONG`: reported although it would succeed. Fix it if the kernel gives the program
  enough information. Otherwise describe it under "Known over-reporting" in
  `docs/design.md` and add it to `overReported()` in `test/fileops/main.go`.
- `CHANGED`: a read-only root filesystem has another effect than `EROFS`. The audit relies on
  this not happening. Find the reason in the kernel source first.
- "fail in another way": expected, see `docs/design.md`.

## Before debugging a failed test

- `rofs-audit` audits the whole host. `containers.sh` fails if any other container writes
  meanwhile. The scripts that filter by hostname or pod can overlap.
- Process names are cut to 15 characters.
- Linux 5.15 has no `bpf_strncmp()`, and loops have to be unrolled.
- The x86-64 runners of GitHub differ (Azure, AWS) in kernel and boot method. Compare the
  steps "Kernel" and "Set up job" with the last good run.
- `test/kubernetes.sh` creates its own cluster. Never use the current context of `kubectl`,
  which may be a real cluster.
