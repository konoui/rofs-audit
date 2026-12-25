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
	found, _, err := check(root, reviewedList)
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
	for _, c := range []struct{ name, file, old, new, want string }{
		{"new reader", "mm/x.c", "", "int new_call(void)\n{\n\tif (__mnt_is_readonly(m))\n\t\treturn 1;\n}\n", "not reviewed: mm/x.c new_call __mnt_is_readonly"},
		{"new reader in a macro", "include/x.h", "", "#define RO(m) \\\n\t(m->mnt_flags & MNT_READONLY)\n", "not reviewed: include/x.h - MNT_READONLY"},
		{"new error", "kernel/x.c", "", "int new_call(void)\n{\n\treturn -EROFS;\n}\n", "not reviewed: kernel/x.c new_call EROFS"},
		{"new argument", "security/security.c", "(struct inode *inode,", "(struct mnt_idmap *idmap, struct inode *inode,", "the arguments of security_inode_permission"},
		{"new caller of a hook", "kernel/x.c", "", "SYSCALL_DEFINE2(new_call, int, a, int, b)\n{\n\treturn mnt_want_write(m);\n}\n", "not reviewed: kernel/x.c sys_new_call mnt_want_write"},
		{"hook removed", "fs/namespace.c", "int mnt_want_write(", "int mnt_want_write2(", "mnt_want_write does not exist"},
		{"hook before the check", "fs/open.c", "\terror = file_get_write_access(f);\n\treturn security_file_open(f);", "\tsecurity_file_open(f);\n\treturn file_get_write_access(f);", "do_dentry_open does not call"},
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
