// SPDX-License-Identifier: GPL-2.0-only OR MIT
//
// Records every operation on an overlayfs mount that would fail with EROFS if
// the mount were read-only. Nothing is blocked or modified.
//
// The hooks sit on the VFS functions through which the kernel asks "may I
// write to this mount?". See docs/design.md for why these four are enough.
#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#define OVERLAYFS_MAGIC 0x794c7630
#define FMODE_WRITE 0x2
#define MAY_WRITE 0x2
#define MAY_ACCESS 0x10
#define AT_FDCWD -100
#define S_IFMT 0170000
#define S_IFDIR 0040000
#define S_IFREG 0100000
#define S_IFLNK 0120000

#define MAX_COMPONENTS 16
#define NAME_LEN 64
#define PATH_LEN 256
#define MAX_CGROUPS 8
#define MAX_PARENTS 8
#define CGROUP_NAME_LEN 128 // a container ID has 64 characters, plus prefix and suffix
#define MAX_SYSCALLS 512

// Only the fields that are used; CO-RE relocates them for the running kernel.
#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)
struct super_block { __u32 s_dev; unsigned long s_magic; };
struct inode { __u16 i_mode; struct super_block *i_sb; };
struct qstr { const unsigned char *name; };
struct dentry { struct dentry *d_parent; struct qstr d_name; struct super_block *d_sb; };
struct vfsmount { struct super_block *mnt_sb; };
struct mount { struct mount *mnt_parent; struct vfsmount mnt; };
struct path { struct vfsmount *mnt; struct dentry *dentry; };
struct file { unsigned int f_mode; struct path f_path; struct inode *f_inode; };
struct fdtable { unsigned int max_fds; struct file **fd; };
struct files_struct { struct fdtable *fdt; };
struct fs_struct { struct path root; struct path pwd; };
struct mm_struct { struct file *exe_file; };
struct cgroup_subsys_state { struct cgroup *cgroup; struct cgroup_subsys_state *parent; };
struct kernfs_node { const char *name; __u64 id; };
struct cgroup { struct cgroup_subsys_state self; int level; struct kernfs_node *kn; };
struct css_set { struct cgroup *dfl_cgrp; };
struct new_utsname { char nodename[65]; };
struct uts_namespace { struct new_utsname name; };
struct mnt_namespace;
struct nsproxy { struct uts_namespace *uts_ns; struct mnt_namespace *mnt_ns; };
struct task_struct {
	struct nsproxy *nsproxy;
	struct css_set *cgroups;
	struct fs_struct *fs;
	struct files_struct *files;
	struct mm_struct *mm;
	struct task_struct *real_parent, *group_leader;
	char comm[16];
};
#if defined(__TARGET_ARCH_x86)
struct pt_regs { unsigned long r10, dx, si, di, orig_ax; };
#elif defined(__TARGET_ARCH_arm64)
struct pt_regs { unsigned long regs[31]; unsigned long orig_x0; int syscallno; };
#endif
#pragma clang attribute pop

enum hook { HOOK_WANT_WRITE = 1, HOOK_WANT_WRITE_FILE, HOOK_OPEN_WRITE, HOOK_ACCESS, HOOK_MAX };

struct cgroup_path {
	__u32 used;      // entries in name[], deepest first, without the root
	__u32 truncated; // name[] does not reach the root
	char name[MAX_CGROUPS][CGROUP_NAME_LEN];
};

// Everything up to first_tgid identifies an operation: repeating it only
// increases its counter. Read by internal/probe/probe.go.
struct event {
	__u64 cgroup;
	__u64 runtime;        // cgroup of the container runtime, if the task may be preparing a container
	__u32 dev;
	__s32 syscall;
	__u8 hook;
	__u8 container_root;  // the task's root directory is on this overlayfs
	__u8 components;      // used entries in base[], deepest directory first
	__u8 truncated;       // base[] was too short for the whole path
	__u8 exe_components;  // the same for exe[]
	__u8 exe_truncated;
	__u8 pad[2];
	char comm[16];
	char parent[16];      // process name of the parent
	char arg[PATH_LEN];   // path exactly as the application passed it
	char base[MAX_COMPONENTS][NAME_LEN]; // directory that arg is relative to, or the file itself
	char exe[MAX_COMPONENTS][NAME_LEN];  // the running executable
	__u32 first_tgid, first_tid;
	__u64 id[2];
	struct cgroup_path cgroup_path, runtime_path;
	char hostname[72];
};
#define EVENT_WORDS (__builtin_offsetof(struct event, first_tgid) / 8)

// Which syscall arguments hold the path (1-based; 0 means none).
struct syscall_args { __u8 path, dirfd; };

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 32 << 20);
} events SEC(".maps");

// How often each operation happened, by the hash of its event.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1 << 17);
	__type(key, __u64[2]);
	__type(value, __u64);
} counts SEC(".maps");

// Events are too large for the stack. Each hook has its own slot, because
// the kernel never runs one program twice at a time on a CPU, but may run
// two different ones.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, HOOK_MAX);
	__type(key, __u32);
	__type(value, struct event);
} scratch SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} dropped SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_SYSCALLS);
	__type(key, __u32);
	__type(value, struct syscall_args);
} syscalls SEC(".maps");

// If id is not 0, only tasks below this cgroup are audited.
struct scope { __u64 id; __u32 level, pad; }; // pad: Linux 5.15 rejects uninitialized padding
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct scope);
} scope SEC(".maps");

// Filled by own_cgroup.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct event);
} own SEC(".maps");

// Strong reference: loading fails if the kernel configuration is not readable.
extern _Bool CONFIG_LTO_NONE __kconfig;

// Run once from user space before the audit starts.
SEC("syscall")
int lto_none(void *ctx)
{
	return CONFIG_LTO_NONE;
}

static __always_inline long syscall_nr(struct pt_regs *regs)
{
#if defined(__TARGET_ARCH_x86)
	return BPF_CORE_READ(regs, orig_ax);
#else
	return BPF_CORE_READ(regs, syscallno);
#endif
}

static __always_inline unsigned long syscall_arg(struct pt_regs *regs, int n)
{
#if defined(__TARGET_ARCH_x86)
	switch (n) {
	case 1: return BPF_CORE_READ(regs, di);
	case 2: return BPF_CORE_READ(regs, si);
	case 3: return BPF_CORE_READ(regs, dx);
	case 4: return BPF_CORE_READ(regs, r10);
	}
#else
	switch (n) {
	case 1: return BPF_CORE_READ(regs, orig_x0);
	case 2: return BPF_CORE_READ(regs, regs[1]);
	case 3: return BPF_CORE_READ(regs, regs[2]);
	case 4: return BPF_CORE_READ(regs, regs[3]);
	}
#endif
	return 0;
}

static __always_inline void walk(struct dentry *d, char names[][NAME_LEN], __u8 *used, __u8 *truncated)
{
	for (int i = 0; i < MAX_COMPONENTS; i++) {
		struct dentry *parent = BPF_CORE_READ(d, d_parent);
		if (!d || d == parent)
			return;
		bpf_probe_read_kernel_str(names[i], NAME_LEN, BPF_CORE_READ(d, d_name.name));
		*used = i + 1;
		d = parent;
	}
	if (d && d != BPF_CORE_READ(d, d_parent))
		*truncated = 1;
}

// The path is a hint for the reader. A failure here never drops the event.
static __always_inline void describe(struct event *e, struct task_struct *task, struct dentry *file)
{
	struct pt_regs *regs = (struct pt_regs *)bpf_task_pt_regs(task);
	__u32 nr = e->syscall = syscall_nr(regs);

	if (file) {
		walk(file, e->base, &e->components, &e->truncated);
		return;
	}
	struct syscall_args *a = nr < MAX_SYSCALLS ? bpf_map_lookup_elem(&syscalls, &nr) : 0;
	if (!a || (!a->path && !a->dirfd))
		return;
	if (a->path)
		bpf_probe_read_user_str(e->arg, PATH_LEN, (void *)syscall_arg(regs, a->path));
	if (e->arg[0] == '/')
		return;
	int dirfd = a->dirfd ? (int)syscall_arg(regs, a->dirfd) : AT_FDCWD;
	struct dentry *base = 0;
	if (dirfd == AT_FDCWD) {
		base = BPF_CORE_READ(task, fs, pwd.dentry);
	} else {
		struct fdtable *t = BPF_CORE_READ(task, files, fdt);
		if (dirfd >= 0 && (__u32)dirfd < BPF_CORE_READ(t, max_fds)) {
			struct file *f = 0;
			bpf_probe_read_kernel(&f, sizeof(f), BPF_CORE_READ(t, fd) + dirfd);
			base = BPF_CORE_READ(f, f_path.dentry);
		}
	}
	if (base)
		walk(base, e->base, &e->components, &e->truncated);
}

// Read here rather than looked up by user space, which may not see the cgroups
// of other containers, or only after they are gone.
static __always_inline void name_cgroup(struct cgroup_path *p, struct cgroup *c)
{
	int level = BPF_CORE_READ(c, level);

	p->used = 0;
	p->truncated = 1; // the operation is reported if this stays 1
	// Linux 5.15 rejects a loop that starts right after a function call.
	#pragma clang loop unroll(full)
	for (int i = 0; i <= MAX_CGROUPS; i++) {
		if (!c)
			return;
		struct cgroup *parent = BPF_CORE_READ(c, self.parent, cgroup);
		if (!parent)
			p->truncated = i != level;
		if (!parent || i == MAX_CGROUPS)
			return;
		if (bpf_probe_read_kernel_str(p->name[i], CGROUP_NAME_LEN, BPF_CORE_READ(c, kn, name)) <= 1)
			return; // unreadable or empty
		p->used = i + 1;
		c = parent;
	}
}

// The next two are run from user space before the audit starts.

// Stores the names of the caller's cgroup in own.
SEC("syscall")
int own_cgroup(void *ctx)
{
	__u32 zero = 0;
	struct event *e = bpf_map_lookup_elem(&own, &zero);
	if (!e)
		return -1;
	name_cgroup(&e->cgroup_path, BPF_CORE_READ(bpf_get_current_task_btf(), cgroups, dfl_cgrp));
	return 0;
}

struct up { __u32 levels; };

// Limits the audit to the cgroup that is this many levels above the caller's.
SEC("syscall")
int set_scope(struct up *ctx)
{
	struct task_struct *task = bpf_get_current_task_btf();
	__u32 zero = 0, level = BPF_CORE_READ(task, cgroups, dfl_cgrp, level) - ctx->levels;
	struct scope s = {.level = level, .id = bpf_get_current_ancestor_cgroup_id(level)};
	if (!s.id)
		return -1;
	return bpf_map_update_elem(&scope, &zero, &s, BPF_ANY);
}

static __always_inline int out_of_scope(void)
{
	__u32 zero = 0;
	struct scope *s = bpf_map_lookup_elem(&scope, &zero);
	return s && s->id && bpf_get_current_ancestor_cgroup_id(s->level) != s->id;
}

static __always_inline void count_drop(void)
{
	__u32 zero = 0;
	__u64 *n = bpf_map_lookup_elem(&dropped, &zero);
	if (n)
		__sync_fetch_and_add(n, 1);
}

// Returns the cgroup of the container runtime if the task may be preparing a
// container, otherwise 0. Such a task has its own mount namespace, but still the root
// of the runtime, which is its first parent in another cgroup. User space also checks
// that this cgroup is outside of the container.
static __always_inline struct cgroup *runtime_of(struct task_struct *task)
{
	struct cgroup *cgroup = BPF_CORE_READ(task, cgroups, dfl_cgrp);
	struct mnt_namespace *ns = BPF_CORE_READ(task, nsproxy, mnt_ns);
	struct dentry *root = BPF_CORE_READ(task, fs, root.dentry);
	struct vfsmount *mnt = BPF_CORE_READ(task, fs, root.mnt);
	struct mount *m = (void *)mnt - bpf_core_field_offset(struct mount, mnt);
	struct mount *top = BPF_CORE_READ(m, mnt_parent);

	// The root of a mount namespace is mounted on the topmost mount, which is its
	// own parent. A chroot to a volume is further down.
	if (!cgroup || !ns || !root || !mnt || !top || BPF_CORE_READ(top, mnt_parent) != top)
		return 0;
	#pragma clang loop unroll(full)
	for (int i = 0; i < MAX_PARENTS; i++) {
		task = BPF_CORE_READ(task, real_parent);
		struct cgroup *other = BPF_CORE_READ(task, cgroups, dfl_cgrp);
		if (other == cgroup)
			continue;
		if (BPF_CORE_READ(task, fs, root.dentry) != root || BPF_CORE_READ(task, nsproxy, mnt_ns) == ns)
			return 0;
		return other;
	}
	return 0;
}

static __always_inline int record(struct super_block *sb, __u32 hook, struct dentry *file)
{
	if (out_of_scope())
		return 0;
	struct event *e = bpf_map_lookup_elem(&scratch, &hook);
	if (!e) {
		count_drop();
		return 0;
	}
	__u64 *words = (__u64 *)e;
	for (int i = 0; i < EVENT_WORDS; i++)
		*(volatile __u64 *)&words[i] = 0; // volatile: BPF has no memset()

	struct task_struct *task = bpf_get_current_task_btf();
	e->cgroup = bpf_get_current_cgroup_id();
	e->dev = BPF_CORE_READ(sb, s_dev);
	e->hook = hook;
	e->container_root = BPF_CORE_READ(task, fs, root.mnt, mnt_sb) == sb;
	struct cgroup *runtime = e->container_root ? 0 : runtime_of(task);
	e->runtime = BPF_CORE_READ(runtime, kn, id);
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	BPF_CORE_READ_STR_INTO(&e->parent, task, real_parent, group_leader, comm);
	walk(BPF_CORE_READ(task, mm, exe_file, f_path.dentry), e->exe, &e->exe_components, &e->exe_truncated);
	describe(e, task, file);

	// Two FNV-1a style hashes. If two operations ever collided, one of them
	// would be missing from the list, but the other one is in it: a collision
	// cannot turn a violation into a clean result.
	__u64 h0 = 0xcbf29ce484222325, h1 = 0x9e3779b97f4a7c15;
	for (int i = 0; i < EVENT_WORDS; i++) {
		h0 = (h0 ^ words[i]) * 0x100000001b3;
		h0 ^= h0 >> 32;
		h1 = (h1 ^ words[i]) * 0xff51afd7ed558ccd;
		h1 ^= h1 >> 29;
	}
	e->id[0] = h0;
	e->id[1] = h1;

	__u64 one = 1;
	__u64 *n = bpf_map_lookup_elem(&counts, &e->id);
	if (!n && bpf_map_update_elem(&counts, &e->id, &one, BPF_NOEXIST))
		n = bpf_map_lookup_elem(&counts, &e->id); // another CPU was first, or the map is full
	if (n) {
		__sync_fetch_and_add(n, 1);
		return 0;
	}
	__u64 id = bpf_get_current_pid_tgid();
	e->first_tgid = id >> 32;
	e->first_tid = (__u32)id;
	name_cgroup(&e->cgroup_path, BPF_CORE_READ(task, cgroups, dfl_cgrp));
	name_cgroup(&e->runtime_path, runtime);
	e->hostname[0] = 0;
	BPF_CORE_READ_STR_INTO(&e->hostname, task, nsproxy, uts_ns, name.nodename);
	if (bpf_ringbuf_output(&events, e, sizeof(*e), 0))
		count_drop();
	return 0;
}

static __always_inline int is_special(struct inode *inode)
{
	__u16 type = BPF_CORE_READ(inode, i_mode) & S_IFMT;
	return type != S_IFREG && type != S_IFDIR && type != S_IFLNK;
}

// create, delete, rename, link, truncate, chmod, chown, utimes, setxattr, ...
SEC("fentry/mnt_want_write")
int BPF_PROG(want_write, struct vfsmount *mnt)
{
	struct super_block *sb = BPF_CORE_READ(mnt, mnt_sb);
	if (BPF_CORE_READ(sb, s_magic) != OVERLAYFS_MAGIC)
		return 0;
	return record(sb, HOOK_WANT_WRITE, 0);
}

// the same through a file descriptor: fchown, fsetxattr, FS_IOC_SETFLAGS, ...
SEC("fentry/mnt_want_write_file")
int BPF_PROG(want_write_file, struct file *file)
{
	struct super_block *sb = BPF_CORE_READ(file, f_path.mnt, mnt_sb);
	if (BPF_CORE_READ(sb, s_magic) != OVERLAYFS_MAGIC)
		return 0;
	return record(sb, HOOK_WANT_WRITE_FILE, BPF_CORE_READ(file, f_path.dentry));
}

// open for writing. Device nodes, FIFOs and sockets stay writable on a
// read-only mount, so they are skipped exactly as do_dentry_open() does.
SEC("fentry/security_file_open")
int BPF_PROG(open_write, struct file *file)
{
	if (!(BPF_CORE_READ(file, f_mode) & FMODE_WRITE))
		return 0;
	struct super_block *sb = BPF_CORE_READ(file, f_path.mnt, mnt_sb);
	if (BPF_CORE_READ(sb, s_magic) != OVERLAYFS_MAGIC || is_special(BPF_CORE_READ(file, f_inode)))
		return 0;
	return record(sb, HOOK_OPEN_WRITE, BPF_CORE_READ(file, f_path.dentry));
}

// access(W_OK) and friends: MAY_ACCESS together with MAY_WRITE.
SEC("fentry/security_inode_permission")
int BPF_PROG(access_write, struct inode *inode, int mask)
{
	if ((mask & (MAY_ACCESS | MAY_WRITE)) != (MAY_ACCESS | MAY_WRITE))
		return 0;
	struct super_block *sb = BPF_CORE_READ(inode, i_sb);
	if (BPF_CORE_READ(sb, s_magic) != OVERLAYFS_MAGIC || is_special(inode))
		return 0;
	return record(sb, HOOK_ACCESS, 0);
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
