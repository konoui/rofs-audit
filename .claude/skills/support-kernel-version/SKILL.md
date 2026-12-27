---
name: support-kernel-version
description: Review a new Linux version for rofs-audit and support it. Use when the "kernel" workflow or tools/kernelcheck reports differences, when rofs-audit warns that a kernel has not been reviewed, or when it does not load on a newer kernel.
---

# Support a new Linux version

There are two separate questions: does the program still load and read the right fields, and
does the kernel have new ways to fail with `EROFS` that no hook sees? The tests answer the
first one, only reading the source answers the second.

1. Get the source and run `tools/kernelcheck` as described in `docs/design.md`. Get the last
   reviewed version (`cmd/rofs-audit/kernel.go`) as well, to compare the two.
2. Judge every line of the output:
   - A place that reads the read-only flag or returns `EROFS`: can an application reach it,
     and does one of the four hooks run before it, or after it with nothing in between that
     only fails on a read-only mount? If so, add it to `tools/kernelcheck/reviewed.txt`
     under the heading that gives the reason. If not, the audit misses it: it needs a hook.
   - A new caller of a hook: if an application can reach it, add an operation to
     `internal/selftest/ops.go`, and to `test/fileops/main.go` if it takes a path. It must be
     skipped, not fail, where the kernel does not have it.
   - A changed function (`source:`): read the diff between the two versions. What matters is
     the order of the check and the hook. Only then add the new fingerprint.
   - Changed arguments of a hook: the program has to handle both forms.
3. Compare the definitions of the structs that `bpf/audit.bpf.c` declares. A field that moved
   into another struct or union makes the program fail to load; `struct dentry___v7_1` shows
   how to handle both. `kernelcheck` does not look at this.
4. Run `test/kernel.sh <version>`, on both architectures, and the oldest kernel again.
5. Update `reviewedMajor` and `reviewedMinor`, `kernel_test.go` next to it, and the versions
   in `README.md` and `docs/design.md`. Run `kernelcheck` on all versions listed there: a
   changed list must still accept them.
6. If the eBPF program changed, continue with the skill `verify-ebpf-change`.

Do not raise the reviewed version because the tests pass. They only know operations that
already existed.
