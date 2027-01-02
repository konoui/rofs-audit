---
name: support-kernel-version
description: Review a new Linux version for rofs-audit and support it. Use when the "kernel" workflow or tools/kernelcheck reports differences, when rofs-audit warns that a kernel has not been reviewed, or when it does not load on a newer kernel.
---

# Support a new Linux version

The tests show whether the program still loads and reads the right fields. They do not show
whether the kernel has new ways to fail with `EROFS`. For that, read the source.

1. Get the source with `tools/kernelcheck/fetch.sh` and run `tools/kernelcheck`. Get the last
   reviewed version (`cmd/rofs-audit/kernel.go`) as well, to compare the two. Run it on the
   whole archive of the new version from kernel.org, too: it includes the drivers.
2. Judge every line of the output:
   - A place that reads the read-only flag or returns `EROFS`: can an application reach it,
     and does one of the four hooks run before it, or after it with nothing in between that
     only fails on a read-only mount? If so, add it to `tools/kernelcheck/reviewed.txt`
     under the heading that gives the reason. If not, the audit misses it: it needs a hook.
   - A new caller of a hook: if an application can reach it, add an operation to
     `internal/selftest/ops.go`, and to `test/fileops/main.go` if it takes a path. It must be
     skipped, not fail, where the kernel does not have it.
   - `goes-on`: the function does not return at once after a failed check, so it may have the
     same result on a writable mount. If an application can reach it on a root filesystem, the
     program has to take the record back: compare it with `filename_create()` in
     `docs/design.md`. Otherwise, add it to `reviewed.txt` with the reason.
   - A changed function (`source:`): read the diff between the two versions. What the comment
     above its fingerprints in `reviewed.txt` says must still be true. Only then add the new
     fingerprint.
   - Changed arguments of a hook: the program has to handle both forms.
3. Compare the definitions of the structs that `bpf/audit.bpf.c` declares. A field that moved
   into another struct or union makes the program fail to load; `struct dentry___v7_1` shows
   how to handle both. `kernelcheck` does not look at this. Also check in `arch/Kconfig`
   that LTO still depends on `CC_IS_CLANG`, see `builtWithGCC()`.
4. Run `test/kernel.sh <version>`, on both architectures, and the oldest kernel again.
5. When the review is done, update `reviewedMajor` and `reviewedMinor`
   and the versions in `README.md` and `docs/design.md`. Run `kernelcheck` on all versions
   listed there: a changed list must still accept them.
6. If the eBPF program changed, continue with the skill `verify-ebpf-change`.
