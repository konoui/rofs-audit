package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// tree is a kernel in which everything is as expected.
func tree() map[string]string {
	return map[string]string{
		"fs/namespace.c": `
int mnt_want_write(struct vfsmount *m)
{
	sb_start_write(m->mnt_sb);
	return mnt_get_write_access(m);
}
EXPORT_SYMBOL_GPL(mnt_want_write);

int mnt_want_write_file(struct file *file)
{
	sb_start_write(file_inode(file)->i_sb);
	return mnt_get_write_access_file(file);
}
`,
		"fs/open.c": `
static int do_dentry_open(struct file *f,
			  int (*open)(struct inode *, struct file *))
{
	error = file_get_write_access(f);
	return security_file_open(f);
}

static int do_faccessat(int dfd)
{
	res = inode_permission(inode);
	if (__mnt_is_readonly(path.mnt))
		res = -EROFS;
}
`,
		"fs/namei.c": `
int inode_permission(struct inode *inode, int mask)
{
	do_inode_permission(inode, mask);
	return security_inode_permission(inode, mask);
}

static struct file *path_openat(struct nameidata *nd)
{
	file = alloc_empty_file();
}
`,
		"security/security.c": `
int security_file_open(struct file *file)
{
	return 0;
}

/* security_inode_permission(old, arguments) */
int security_inode_permission(struct inode *inode,
			      int mask)
{
	return 0;
}
EXPORT_SYMBOL(security_inode_permission);
`,
		"include/x.h": "", "ipc/x.c": "", "kernel/x.c": "", "mm/x.c": "",
	}
}

func problems(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, src := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	list := reviewedList
	for _, p := range pinned {
		functions, _ := parse(tree()[p.file])
		for _, f := range functions {
			if f.name == p.name {
				list += p.file + " " + p.name + " " + fingerprint(f.body, p.last) + "\n"
			}
		}
	}
	found, _, err := check(root, list)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(found, "\n")
}

func TestExpectedTreePasses(t *testing.T) {
	if got := problems(t, tree()); got != "" {
		t.Error(got)
	}
}

func TestChangesAreFound(t *testing.T) {
	const function = "int new_call(void)\n{\n\tif (%)\n\t\treturn 1;\n}\n"
	body := func(condition string) string { return strings.Replace(function, "%", condition, 1) }
	for _, c := range []struct{ name, file, old, new, want string }{
		{"new reader", "mm/x.c", "", body("__mnt_is_readonly(m)"), "not reviewed: mm/x.c new_call __mnt_is_readonly"},
		{"new error", "kernel/x.c", "", "int new_call(void)\n{\n\treturn -EROFS;\n}\n", "not reviewed: kernel/x.c new_call EROFS"},
		{"new caller of a hook", "kernel/x.c", "", "SYSCALL_DEFINE2(new_call, int, a, int, b)\n{\n\treturn mnt_want_write(m);\n}\n", "not reviewed: kernel/x.c sys_new_call mnt_want_write"},
		{"new caller in a shared directory of fs", "fs/crypto/x.c", "", body("mnt_want_write_file(f)"), "not reviewed: fs/crypto/x.c new_call mnt_want_write_file"},
		{"new error in a new directory of fs", "fs/new/x.c", "", "int new_call(void)\n{\n\treturn -EROFS;\n}\n", "not reviewed: fs/new/x.c new_call EROFS"},
		{"new error in a header", "include/x.h", "", "static inline int new_call(void)\n{\n\treturn -EROFS;\n}\n", "not reviewed: include/x.h new_call EROFS"},
		{"new caller in the network code", "net/core/x.c", "", body("mnt_want_write(m)"), "not reviewed: net/core/x.c new_call mnt_want_write"},
		{"flag in a single filesystem", "fs/ext4/x.c", "", body("m->mnt_flags & MNT_READONLY"), "not reviewed: fs/ext4/x.c new_call MNT_READONLY"},
		{"function in one line", "include/linux/mount.h", "", "static inline bool ro(struct vfsmount *m) { return m->mnt_flags & MNT_READONLY; }\n", "not reviewed: include/linux/mount.h - static inline bool ro("},
		{"brace at the end of the line", "mm/x.c", "", "int new_call(void) {\n\treturn mnt_want_write(m);\n}\n", "not reviewed: mm/x.c - return mnt_want_write(m);"},
		{"macro in a file with reviewed ones", "include/linux/mount.h", "", "#define MNT_READONLY 0x40\n#define RO(m) \\\n\t(m->mnt_flags & MNT_READONLY)\n", "not reviewed: include/linux/mount.h - (m->mnt_flags & MNT_READONLY)"},
		{"class", "fs/internal.h", "", "DEFINE_CLASS(mnt_write, struct vfsmount *, mnt_put_write_access(_T),\n\t     mnt_get_write_access(m) ? NULL : m, struct vfsmount *m)\n", "not reviewed: fs/internal.h - mnt_get_write_access(m)"},
		{"Rust", "rust/x.rs", "", "    unsafe { bindings::mnt_want_write(m) }\n", "not reviewed: rust/x.rs - unsafe"},
		{"way around a hook", "fs/open.c", "\treturn security_file_open(f);", "\tif (new_flag)\n\t\treturn 0;\n\treturn security_file_open(f);", "not reviewed: fs/open.c do_dentry_open source:"},
		{"hook before the check", "fs/open.c", "\terror = file_get_write_access(f);\n\treturn security_file_open(f);", "\tsecurity_file_open(f);\n\treturn file_get_write_access(f);", "not reviewed: fs/open.c do_dentry_open source:"},
		{"another start of open", "fs/namei.c", "\tfile = alloc_empty_file();", "\tmnt_want_write(m);\n\tfile = alloc_empty_file();", "not reviewed: fs/namei.c path_openat source:"},
		{"new argument", "security/security.c", "(struct inode *inode,", "(struct mnt_idmap *idmap, struct inode *inode,", "the arguments of security_inode_permission"},
		{"hook removed", "fs/namespace.c", "int mnt_want_write(", "int mnt_want_write2(", "mnt_want_write does not exist"},
		{"caller in the same file", "fs/namespace.c", "EXPORT_SYMBOL_GPL(mnt_want_write);", "int other(void)\n{\n\treturn mnt_want_write(m);\n}", "called in its own file, by other"},
	} {
		files := tree()
		if !strings.Contains(files[c.file], c.old) {
			t.Fatalf("%s: nothing to replace", c.name)
		}
		files[c.file] = strings.Replace(files[c.file], c.old, c.new, 1)
		if got := problems(t, files); !strings.Contains(got, c.want) {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
