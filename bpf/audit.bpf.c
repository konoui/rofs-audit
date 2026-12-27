// SPDX-License-Identifier: GPL-2.0-only OR MIT
//
// Records every operation on the root filesystem of a container that would fail with
// EROFS if it were mounted read-only. Nothing is blocked or modified.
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
#define FMODE_CREATED 0x100000
#define O_CREAT 0100
#define O_TRUNC 01000
#define EEXIST 17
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
#define MAX_ROOT_DEPTH 5
#define CGROUP_NAME_LEN 128 // a container ID has 64 characters, plus prefix and suffix
#define MAX_SYSCALLS 512

// Only the fields that are used; CO-RE relocates them for the running kernel.
#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)
struct super_block { __u32 s_dev; unsigned long s_magic; };
struct hlist_node { struct hlist_node *next; };
struct hlist_head { struct hlist_node *first; };
struct inode { __u16 i_mode; struct super_block *i_sb; struct hlist_head i_dentry; };
struct qstr { const unsigned char *name; };
struct dentry {
	struct dentry *d_parent;
	struct qstr d_name;
	struct inode *d_inode;
	union { struct hlist_node d_alias; } d_u;
};
struct dentry___v7_1 { struct hlist_node d_alias; }; // no longer in d_u
struct vfsmount { struct dentry *mnt_root; struct super_block *mnt_sb; };
struct mount { struct mount *mnt_parent; struct dentry *mnt_mountpoint; struct vfsmount mnt; };
struct path { struct vfsmount *mnt; struct dentry *dentry; };
struct file { unsigned int f_mode, f_flags; struct path f_path; struct inode *f_inode; };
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
struct nsproxy { struct uts_namespace *uts_ns; struct mnt_namespace *mnt_ns; };
struct task_struct {
	struct nsproxy *nsproxy;
	struct css_set *cgroups;
	struct fs_struct *fs;
	struct files_struct *files;
	struct mm_struct *mm;
	struct nameidata *nameidata; // set while the kernel follows a path
	struct task_struct *real_parent, *group_leader;
	int tgid;
	char comm[16];
};
#if defined(__TARGET_ARCH_x86)
struct pt_regs { unsigned long r10, dx, si, di, orig_ax; };
#define NR_BIND 49
#elif defined(__TARGET_ARCH_arm64)
struct pt_regs { unsigned long regs[31]; unsigned long orig_x0; int syscallno; };
#define NR_BIND 200
#endif
#pragma clang attribute pop

enum hook {
	HOOK_WANT_WRITE = 1, HOOK_WANT_WRITE_FILE, HOOK_OPEN_WRITE, HOOK_ACCESS,
	HOOK_MKDIR_DONE, HOOK_MKDIRAT_DONE, HOOK_MAX
};

struct cgroup_path {
	__u32 used;      // entries in name[], deepest first, without the root
	__u32 truncated; // name[] does not reach the root
	char name[MAX_CGROUPS][CGROUP_NAME_LEN];
};

// Everything up to first_tgid identifies an operation: repeating it only
// increases its counter. Read by internal/probe/probe.go.
struct event {
	__u64 cgroup;
	__u64 runtime;        // see runtime_of(); keeps setup apart from the same operation by others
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

// How often each operation happened, by the hash of its event, and how often a
// read-only mount would not have made a difference.
struct count { __u64 total, harmless; };
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1 << 17);
	__type(key, __u64[2]);
	__type(value, struct count);
} counts SEC(".maps");

// The last call of mnt_want_write() by each task, until settle() is called or a file is opened.
struct pending { __u64 id[2]; struct super_block *sb; };
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct pending);
} pending SEC(".maps");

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
	__type(value, struct cgroup_path);
} own SEC(".maps");

// Off until every program is attached, because some of them take back what another
// one records.
volatile _Bool recording;

// During the self-test, children of rofs-audit are audited on every filesystem.
volatile _Bool testing;

// Set by init.
struct dentry *host_root; // root directory of the host
__u32 self;               // process ID of rofs-audit, as seen by the host
_Bool own_root_audited;   // whether rofs-audit runs in a container, or on an overlayfs

// Container runtimes mount these files from the host, each on its own, and read-only if
// the root is. Only their name tells them from a volume. In Kubernetes, /etc/hosts stays
// writable; that file is called etc-hosts on the host.
static __always_inline int is_runtime_file(struct dentry *file)
{
	char name[16] = {};

	if ((BPF_CORE_READ(file, d_inode, i_mode) & S_IFMT) != S_IFREG)
		return 0;
	bpf_probe_read_kernel_str(name, sizeof(name), BPF_CORE_READ(file, d_name.name));
#define IS(s) !__builtin_memcmp(name, s, sizeof(s))
	return IS("hosts") || IS("hostname") || IS("resolv.conf") || IS(".containerenv");
#undef IS
}

// Every overlayfs is audited, so are the files above, and any other filesystem if it is
// the root of the task but not of the host. file is the root of the mount. If the mount is
// not known, mnt is 0 and file the file itself; then it may also be another mount of the
// filesystem that the root is on.
static __always_inline int is_audited(struct super_block *sb, struct vfsmount *mnt, struct dentry *file)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct vfsmount *root = BPF_CORE_READ(task, fs, root.mnt);

	if (BPF_CORE_READ(sb, s_magic) == OVERLAYFS_MAGIC || (mnt != root && is_runtime_file(file)))
		return 1;
	if (mnt ? mnt == root : BPF_CORE_READ(root, mnt_sb) == sb)
		return BPF_CORE_READ(root, mnt_root) != host_root;
	return testing && BPF_CORE_READ(task, real_parent, tgid) == self;
}

static __always_inline int is_mount_audited(struct vfsmount *mnt)
{
	return is_audited(BPF_CORE_READ(mnt, mnt_sb), mnt, BPF_CORE_READ(mnt, mnt_root));
}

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

// Stops at the root directory of the container, which may be below that of the
// filesystem.
static __always_inline void walk(struct path *path, char names[][NAME_LEN], __u8 *used, __u8 *truncated)
{
	struct dentry *root = BPF_CORE_READ(bpf_get_current_task_btf(), fs, root.mnt, mnt_root);
	struct dentry *d = BPF_CORE_READ(path, dentry);
	struct vfsmount *mnt = BPF_CORE_READ(path, mnt);
	struct dentry *top = BPF_CORE_READ(mnt, mnt_root);

	for (int i = 0; i < MAX_COMPONENTS; i++) {
		if (d && d == top && d != root) { // continue where this is mounted
			struct mount *m = container_of(mnt, struct mount, mnt);
			d = BPF_CORE_READ(m, mnt_mountpoint);
			mnt = &BPF_CORE_READ(m, mnt_parent)->mnt;
			top = BPF_CORE_READ(mnt, mnt_root);
		}
		struct dentry *parent = BPF_CORE_READ(d, d_parent);
		if (!d || d == parent || d == root)
			return;
		bpf_probe_read_kernel_str(names[i], NAME_LEN, BPF_CORE_READ(d, d_name.name));
		*used = i + 1;
		d = parent;
	}
	if (d && d != root && d != BPF_CORE_READ(d, d_parent))
		*truncated = 1;
}

// The path is a hint for the reader. A failure here never drops the event.
static __always_inline void describe(struct event *e, struct task_struct *task, struct file *file)
{
	struct pt_regs *regs = (struct pt_regs *)bpf_task_pt_regs(task);
	__u32 nr = e->syscall = syscall_nr(regs);

	if (file) {
		walk(&file->f_path, e->base, &e->components, &e->truncated);
		return;
	}
	struct syscall_args *a = nr < MAX_SYSCALLS ? bpf_map_lookup_elem(&syscalls, &nr) : 0;
	if (!a || (!a->path && !a->dirfd))
		return;
	if (a->path) {
		unsigned long path = syscall_arg(regs, a->path);
		__u32 size = PATH_LEN;
		if (nr == NR_BIND) { // the path follows the address family and may lack the final 0
			path += 2;
			size = syscall_arg(regs, 3) - 1;
			if (size > PATH_LEN)
				size = PATH_LEN;
		}
		bpf_probe_read_user_str(e->arg, size, (void *)path);
	}
	if (e->arg[0] == '/')
		return;
	int dirfd = a->dirfd ? (int)syscall_arg(regs, a->dirfd) : AT_FDCWD;
	struct path *base = 0;
	if (dirfd == AT_FDCWD) {
		base = &BPF_CORE_READ(task, fs)->pwd;
	} else {
		struct fdtable *t = BPF_CORE_READ(task, files, fdt);
		if (dirfd >= 0 && (__u32)dirfd < BPF_CORE_READ(t, max_fds)) {
			struct file *f = 0;
			bpf_probe_read_kernel(&f, sizeof(f), BPF_CORE_READ(t, fd) + dirfd);
			base = &f->f_path;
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

// The next three are run from user space before the audit starts.

// Fills in the variables above.
SEC("syscall")
int init(void *ctx)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct vfsmount *root = BPF_CORE_READ(task, fs, root.mnt);

	self = bpf_get_current_pid_tgid() >> 32;
	for (int i = 0; i < 100; i++) {
		if (BPF_CORE_READ(task, tgid) == 1) { // the first process of the host
			host_root = BPF_CORE_READ(task, fs, root.mnt, mnt_root);
			own_root_audited = is_mount_audited(root);
			return host_root ? 0 : -1;
		}
		task = BPF_CORE_READ(task, real_parent);
	}
	return -1;
}

// Stores the names of the caller's cgroup in own.
SEC("syscall")
int own_cgroup(void *ctx)
{
	__u32 zero = 0;
	struct cgroup_path *p = bpf_map_lookup_elem(&own, &zero);
	if (!p)
		return -1;
	name_cgroup(p, BPF_CORE_READ(bpf_get_current_task_btf(), cgroups, dfl_cgrp));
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

// Returns whether two root directories are the same mount in two mount namespaces, one of
// which is a copy of the other. The mounts below them have to be the same, too: they
// differ after a chroot to a volume. Their number depends on how the host was booted.
static __always_inline int is_same_root(struct vfsmount *a, struct vfsmount *b)
{
	struct mount *x = container_of(a, struct mount, mnt), *y = container_of(b, struct mount, mnt);

	#pragma clang loop unroll(full)
	for (int i = 0; i < MAX_ROOT_DEPTH; i++) {
		struct mount *below_x = BPF_CORE_READ(x, mnt_parent), *below_y = BPF_CORE_READ(y, mnt_parent);
		if (!below_x || !below_y || BPF_CORE_READ(x, mnt.mnt_root) != BPF_CORE_READ(y, mnt.mnt_root) ||
		    BPF_CORE_READ(x, mnt_mountpoint) != BPF_CORE_READ(y, mnt_mountpoint))
			return 0;
		if (below_x == x || below_y == y) // the lowest mount is its own parent
			return below_x == x && below_y == y;
		x = below_x;
		y = below_y;
	}
	return 0;
}

// Returns the cgroup of the container runtime if the task may be preparing a
// container, otherwise 0. Such a task has its own mount namespace, but still the root
// of the runtime, which is its first parent in another cgroup, and so has every
// process in between. User space also checks that the cgroup is outside of the
// container.
static __always_inline struct cgroup *runtime_of(struct task_struct *task)
{
	struct cgroup *cgroup = BPF_CORE_READ(task, cgroups, dfl_cgrp), *other = cgroup;
	struct mnt_namespace *ns = BPF_CORE_READ(task, nsproxy, mnt_ns);
	struct dentry *root = BPF_CORE_READ(task, fs, root.dentry);
	struct vfsmount *mnt = BPF_CORE_READ(task, fs, root.mnt);

	if (!cgroup || !ns || !root || !mnt)
		return 0;
	#pragma clang loop unroll(full)
	for (int i = 0; i < MAX_PARENTS; i++) {
		task = BPF_CORE_READ(task, real_parent);
		if (BPF_CORE_READ(task, fs, root.dentry) != root)
			return 0;
		other = BPF_CORE_READ(task, cgroups, dfl_cgrp);
		if (other != cgroup)
			break;
	}
	if (other == cgroup || BPF_CORE_READ(task, nsproxy, mnt_ns) == ns ||
	    !is_same_root(mnt, BPF_CORE_READ(task, fs, root.mnt)))
		return 0;
	return other;
}

// Fills in everything that identifies the operation, and id. Returns the cgroup of
// the runtime, see runtime_of().
static __always_inline struct cgroup *identify(struct event *e, struct task_struct *task,
					       struct super_block *sb, __u32 hook, struct file *file)
{
	__u64 *words = (__u64 *)e;
	for (int i = 0; i < EVENT_WORDS; i++)
		*(volatile __u64 *)&words[i] = 0; // volatile: BPF has no memset()

	e->cgroup = bpf_get_current_cgroup_id();
	e->dev = BPF_CORE_READ(sb, s_dev);
	e->hook = hook;
	// Another filesystem can also be the root of a service of the host.
	e->container_root = BPF_CORE_READ(sb, s_magic) == OVERLAYFS_MAGIC &&
			    BPF_CORE_READ(task, fs, root.mnt, mnt_sb) == sb;
	struct cgroup *runtime = e->container_root ? 0 : runtime_of(task);
	if (runtime)
		e->runtime = BPF_CORE_READ(runtime, kn, id);
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	BPF_CORE_READ_STR_INTO(&e->parent, task, real_parent, group_leader, comm);
	walk(&BPF_CORE_READ(task, mm, exe_file)->f_path, e->exe, &e->exe_components, &e->exe_truncated);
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
	return runtime;
}

static __always_inline int record(struct super_block *sb, __u32 hook, struct file *file)
{
	if (!recording || out_of_scope())
		return 0;
	struct event *e = bpf_map_lookup_elem(&scratch, &hook);
	if (!e) {
		count_drop();
		return 0;
	}
	struct task_struct *task = bpf_get_current_task_btf();
	struct cgroup *runtime = identify(e, task, sb, hook, file);

	if (hook == HOOK_WANT_WRITE) {
		struct pending *p = bpf_task_storage_get(&pending, task, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
		if (p) {
			p->id[0] = e->id[0];
			p->id[1] = e->id[1];
			p->sb = sb;
		}
	}

	struct count one = {.total = 1};
	struct count *n = bpf_map_lookup_elem(&counts, &e->id);
	if (!n && bpf_map_update_elem(&counts, &e->id, &one, BPF_NOEXIST))
		n = bpf_map_lookup_elem(&counts, &e->id); // another CPU was first, or the map is full
	if (n) {
		__sync_fetch_and_add(&n->total, 1);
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

// The kernel calls mnt_want_write() before it knows whether there is anything to
// write. This is called once it does. If harmless is set, a read-only mount would have
// had the same result, and the call no longer counts. It has to be the same operation:
// the last call may belong to an earlier one. In any doubt, the call still counts.
static __always_inline void settle(__u32 slot, int harmless)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct pending *p = bpf_task_storage_get(&pending, task, 0, 0);
	if (!p || !p->sb)
		return;
	struct super_block *sb = p->sb;
	p->sb = 0;
	if (!harmless)
		return;
	struct event *e = bpf_map_lookup_elem(&scratch, &slot);
	if (!e)
		return;
	identify(e, task, sb, HOOK_WANT_WRITE, 0);
	if (e->id[0] != p->id[0] || e->id[1] != p->id[1])
		return;
	struct count *n = bpf_map_lookup_elem(&counts, &p->id);
	if (n)
		__sync_fetch_and_add(&n->harmless, 1);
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
	if (!is_mount_audited(mnt))
		return 0;
	return record(BPF_CORE_READ(mnt, mnt_sb), HOOK_WANT_WRITE, 0);
}

// the same through a file descriptor: fchown, fsetxattr, FS_IOC_SETFLAGS, ...
SEC("fentry/mnt_want_write_file")
int BPF_PROG(want_write_file, struct file *file)
{
	struct vfsmount *mnt = BPF_CORE_READ(file, f_path.mnt);
	if (!is_mount_audited(mnt))
		return 0;
	return record(BPF_CORE_READ(mnt, mnt_sb), HOOK_WANT_WRITE_FILE, file);
}

// An open begins. If an earlier one failed after mnt_want_write(), its call counts, even if
// this one looks the same and succeeds without writing. Since Linux 6.12, opening a file
// that exists does not always call mnt_want_write().
SEC("fentry/alloc_empty_file")
int open_start(void *ctx)
{
	struct pending *p = bpf_task_storage_get(&pending, bpf_get_current_task_btf(), 0, 0);
	if (p)
		p->sb = 0;
	return 0;
}

// open for writing. Device nodes, FIFOs and sockets stay writable on a
// read-only mount, so they are skipped exactly as do_dentry_open() does. With
// O_CREAT, the file may exist already. A symbolic link may also lead to another mount. If
// no path is being followed, the kernel opens a file for itself, as overlayfs does to
// rename one.
SEC("fentry/security_file_open")
int BPF_PROG(open_write, struct file *file)
{
	__u32 mode = file->f_mode, flags = file->f_flags;
	if (!(mode & FMODE_WRITE) && !(flags & (O_CREAT | O_TRUNC)))
		return 0;
	struct vfsmount *mnt = BPF_CORE_READ(file, f_path.mnt);
	int writable = !is_mount_audited(mnt) || is_special(BPF_CORE_READ(file, f_inode));
	if (BPF_CORE_READ(bpf_get_current_task_btf(), nameidata))
		settle(HOOK_OPEN_WRITE, writable || !(mode & (FMODE_WRITE | FMODE_CREATED) || flags & O_TRUNC));
	if (writable || !(mode & FMODE_WRITE))
		return 0;
	return record(BPF_CORE_READ(mnt, mnt_sb), HOOK_OPEN_WRITE, file);
}

// access(W_OK) and friends: MAY_ACCESS together with MAY_WRITE. The arguments are the
// inode and the mask. Since Linux 7.4, there is another one before them.
SEC("fentry/security_inode_permission")
int access_write(__u64 *ctx)
{
	__u64 args[2] = {ctx[0], ctx[1]};
	// Linux 5.15 cannot count the arguments.
	if (bpf_core_enum_value_exists(enum bpf_func_id, BPF_FUNC_get_func_arg) && bpf_get_func_arg_cnt(ctx) == 3) {
		bpf_get_func_arg(ctx, 1, &args[0]);
		bpf_get_func_arg(ctx, 2, &args[1]);
	}
	struct inode *inode = (void *)args[0];
	int mask = args[1];
	if ((mask & (MAY_ACCESS | MAY_WRITE)) != (MAY_ACCESS | MAY_WRITE))
		return 0;
	struct super_block *sb = BPF_CORE_READ(inode, i_sb);
	void *alias = BPF_CORE_READ(inode, i_dentry.first);
	struct dentry *file = alias - (bpf_core_field_exists(struct dentry___v7_1, d_alias) ?
				       bpf_core_field_offset(struct dentry___v7_1, d_alias) :
				       bpf_core_field_offset(struct dentry, d_u.d_alias));
	if (!is_audited(sb, 0, file) || is_special(inode))
		return 0;
	return record(sb, HOOK_ACCESS, 0);
}

// mkdir of something that exists fails with EEXIST on any mount. There is no hook
// for this in between, so this is the end of the system call.
#if defined(__TARGET_ARCH_x86)
SEC("fexit/__x64_sys_mkdir")
int BPF_PROG(mkdir_done, const struct pt_regs *regs, long ret)
{
	settle(HOOK_MKDIR_DONE, ret == -EEXIST);
	return 0;
}

SEC("fexit/__x64_sys_mkdirat")
#else
SEC("fexit/__arm64_sys_mkdirat")
#endif
int BPF_PROG(mkdirat_done, const struct pt_regs *regs, long ret)
{
	settle(HOOK_MKDIRAT_DONE, ret == -EEXIST);
	return 0;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
