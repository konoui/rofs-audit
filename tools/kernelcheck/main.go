// Command kernelcheck compares Linux source trees with the review behind
// docs/design.md. It fails if a tree reads the read-only mount flag in a place
// that nobody has reviewed, if a hooked function has changed, or if a function goes on
// after a failed check.
//
// A new place has to be reviewed by hand and added to reviewed.txt.
package main

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

//go:embed reviewed.txt
var reviewedList string

// flagReaders matches everything that reads the flag, and every call of the
// hooks that are placed next to a check instead of at it.
var flagReaders = regexp.MustCompile(`\b(MNT_READONLY|__mnt_is_readonly|mnt_is_readonly|` +
	`__mnt_want_write|__mnt_want_write_file|mnt_get_write_access|mnt_get_write_access_file|file_get_write_access|` +
	`security_file_open|security_inode_permission)\b`)

// genericWords are searched as well, except in specific code: new errors, and
// callers of the hooks. The audit records what the callers do, but each one
// should be in the self-test if an application can reach it.
var genericWords = regexp.MustCompile(`\b(EROFS|mnt_want_write|mnt_want_write_file|do_dentry_open)\b`)

// specific is code of architectures, drivers, file servers and single filesystems other
// than overlayfs. A directory that is missing here is searched.
var specific = regexp.MustCompile(`^(arch|crypto|drivers|sound|fs/(afs|bcachefs|btrfs|cachefiles|ceph|cifs|efs|erofs|exfat|ext2|ext4|` +
	`f2fs|fat|gfs2|hpfs|isofs|jbd2|jffs2|jfs|lockd|nfs|nfs_common|nfsd|nilfs2|ntfs|ntfs3|ocfs2|orangefs|reiserfs|smb|` +
	`ubifs|ufs|vboxsf|xfs|zonefs))/`)

// wantWrite matches the calls that fail on a read-only mount, with the word before them:
// "return", or the variable that gets the error.
var wantWrite = regexp.MustCompile(`(?:\b(\w+) (?:= )?)?\bmnt_want_write(?:_file)?\(`)

// atOnce matches the code after such a call if the function returns at once when it fails.
// ERR stands for the variable, because regular expressions in Go have no back references.
const atOnce = `^[^;]*; if \((` +
	`(unlikely\()?ERR( < 0)?\)?\) (\{ ([^{};]*; )*)?(return|goto|break)\b|` + // leaves, possibly after cleaning up
	`(!ERR|ERR == 0)\) )` // does the rest only if there is no error

// goesOn returns whether a function goes on after such a call failed. Then it may have the
// same result on a writable mount, and the audit has to take its record back.
func goesOn(body string) bool {
	if !strings.Contains(body, "mnt_want_write") {
		return false // only for speed: few functions call them, and the expressions are slow
	}
	body = oneLine(body)
	after := wantWrite.Split(body, -1)[1:] // up to the next call
	for i, call := range wantWrite.FindAllStringSubmatch(body, -1) {
		if call[1] == "return" {
			continue
		}
		if !regexp.MustCompile(strings.ReplaceAll(atOnce, "ERR", call[1])).MatchString(after[i]) {
			return true
		}
	}
	return false
}

// hints quickly rule out files: each word above contains one of them.
var hints = [][]byte{
	[]byte("READONLY"), []byte("readonly"), []byte("want_write"), []byte("write_access"),
	[]byte("dentry_open"), []byte("security_file_open"), []byte("security_inode_permission"), []byte("EROFS"),
}

// hooks are the functions that bpf/audit.bpf.c attaches to, with the
// arguments that it can handle.
var hooks = []struct {
	file, name string
	args       []string
}{
	{"fs/namespace.c", "mnt_want_write", []string{"struct vfsmount *m"}},
	{"fs/namespace.c", "mnt_want_write_file", []string{"struct file *file"}},
	{"fs/namei.c", "filename_create", []string{"int dfd, struct filename *name, struct path *path, unsigned int lookup_flags"}},
	{"security/security.c", "security_file_open", []string{"struct file *file"}},
	{"security/security.c", "security_inode_permission", []string{
		"struct inode *inode, int mask",
		"const struct mnt_idmap *idmap, struct inode *inode, int mask", // since Linux 7.4
	}},
}

// pinned lists the functions in which it matters how checks and hooks follow
// each other, or how filename_create() goes on after a failed check. Any change up to and
// including last has to be reviewed. open also goes on after one, but in functions that
// change too often to be listed here; the self-test and test/compare.sh cover that.
var pinned = []struct{ file, name, last string }{
	{"fs/open.c", "do_dentry_open", "security_file_open("},
	{"fs/open.c", "do_faccessat", "__mnt_is_readonly("},
	{"fs/namei.c", "inode_permission", "security_inode_permission("},
	{"fs/namei.c", "path_openat", "alloc_empty_file("},
	{"fs/namei.c", "filename_create", "out:"},
	{"fs/namespace.c", "mnt_want_write", "return"},
	{"fs/namespace.c", "mnt_want_write_file", "return"},
}

// fingerprint identifies the source of a function up to and including last.
func fingerprint(body, last string) string {
	if before, _, ok := strings.Cut(body, last); ok {
		body = before + last
	}
	return fmt.Sprintf("source:%.4x", sha256.Sum256([]byte(oneLine(body))))
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// A tree must have the required directories. Missing optional ones are only printed.
var required = []string{"fs", "include", "ipc", "kernel", "mm", "security"}
var optional = []string{"arch", "block", "crypto", "drivers", "init", "io_uring", "lib", "net", "rust", "sound", "virt"}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: kernelcheck <linux source directory>...")
		os.Exit(2)
	}
	code := 0
	for _, root := range os.Args[1:] {
		problems, missing, err := check(root, reviewedList)
		if err != nil {
			fmt.Fprintf(os.Stderr, "kernelcheck: %s: %v\n", root, err)
			os.Exit(2)
		}
		result := "ok"
		if len(problems) > 0 {
			result, code = "REVIEW NEEDED", 1
		}
		fmt.Printf("%s: %s\n", root, result)
		for _, p := range problems {
			fmt.Println("  " + p)
		}
		if len(missing) > 0 {
			fmt.Println("  not in this tree, so not checked:", strings.Join(missing, " "))
		}
	}
	os.Exit(code)
}

// check returns what differs from the review and which directories are absent.
func check(root, list string) (problems, missing []string, err error) {
	for _, d := range required {
		if _, err := os.Stat(filepath.Join(root, d)); err != nil {
			return nil, nil, err
		}
	}
	for _, d := range optional {
		if _, err := os.Stat(filepath.Join(root, d)); err != nil {
			missing = append(missing, d)
		}
	}
	reviewed := map[string]bool{}
	for line := range strings.Lines(list) {
		if !strings.HasPrefix(line, "#") {
			reviewed[oneLine(line)] = true
		}
	}
	functions := map[string]function{} // "file name" -> definition, for hooks and pinned
	expect := func(key string) {
		if !reviewed[key] {
			problems = append(problems, "not reviewed: "+key)
		}
		reviewed[key] = true // report it once
	}
	for _, d := range slices.Concat(required, optional) {
		if slices.Contains(missing, d) {
			continue
		}
		err := filepath.WalkDir(filepath.Join(root, d), func(path string, e fs.DirEntry, err error) error {
			if err != nil || !e.Type().IsRegular() || !slices.Contains([]string{".c", ".h", ".rs"}, filepath.Ext(path)) {
				return err
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			needed := slices.Contains([]string{"fs/open.c", "fs/namei.c", "fs/namespace.c", "security/security.c"}, rel)
			if !needed && !slices.ContainsFunc(hints, func(h []byte) bool { return bytes.Contains(src, h) }) {
				return nil
			}
			words := func(s string) []string {
				found := flagReaders.FindAllString(s, -1)
				if !specific.MatchString(rel) {
					found = append(found, genericWords.FindAllString(s, -1)...)
				}
				if goesOn(s) {
					found = append(found, "goes-on")
				}
				return found
			}
			inside, outside := parse(string(src))
			for _, line := range outside {
				if len(words(declared.ReplaceAllString(line, ""))) > 0 {
					expect(rel + " - " + oneLine(line))
				}
			}
			for _, f := range inside {
				if needed {
					functions[rel+" "+f.name] = f
				}
				for _, w := range words(f.body) {
					expect(rel + " " + f.name + " " + w)
				}
				// A caller in the same file could contain a copy of the hook. Only filename_create()
				// has such callers, and nothing is missed without that hook.
				for _, h := range hooks {
					if rel == h.file && h.name != "filename_create" && regexp.MustCompile(`\b`+h.name+`\(`).MatchString(f.body) {
						problems = append(problems, fmt.Sprintf("%s: %s is called in its own file, by %s", rel, h.name, f.name))
					}
				}
			}
			return nil
		})
		if err != nil {
			return nil, nil, err
		}
	}
	for _, h := range hooks {
		f, ok := functions[h.file+" "+h.name]
		if !ok {
			problems = append(problems, fmt.Sprintf("%s: %s does not exist", h.file, h.name))
		} else if !slices.Contains(h.args, f.args) {
			problems = append(problems, fmt.Sprintf("%s: the arguments of %s are (%s), expected (%s)", h.file, h.name, f.args, strings.Join(h.args, ") or (")))
		}
	}
	for _, p := range pinned {
		if f, ok := functions[p.file+" "+p.name]; !ok {
			problems = append(problems, fmt.Sprintf("%s: %s does not exist", p.file, p.name))
		} else {
			expect(p.file + " " + p.name + " " + fingerprint(f.body, p.last))
		}
	}
	return problems, missing, nil
}

type function struct{ name, args, body string }

var (
	comments   = regexp.MustCompile(`(?s)/\*.*?\*/|//[^\n]*`)
	definition = regexp.MustCompile(`(?s)\b(\w+)\(([^{}]*)\)[^(){};]*$`)
	// declared matches the names of the functions that this tool searches for
	// where they are declared, defined or exported.
	declared = regexp.MustCompile(`\b(int|bool)\s+\w+\(|^(EXPORT_SYMBOL\w*|BTF_ID)\(.*`)
)

// parse splits C source into functions and the lines outside of them. It relies
// on the kernel's coding style: the braces around a function body are in the
// first column. Everything that looks different counts as outside.
func parse(src string) (inside []function, outside []string) {
	var head, body strings.Builder
	var cur *function
	macro := false
	for line := range strings.Lines(comments.ReplaceAllString(src, "")) {
		switch {
		case cur != nil && strings.HasPrefix(line, "}"):
			cur.body = body.String()
			if cur.name == "" {
				outside = slices.AppendSeq(outside, strings.Lines(cur.body))
			} else {
				inside = append(inside, *cur)
			}
			cur = nil
			head.Reset()
			body.Reset()
		case cur != nil:
			body.WriteString(line)
		case strings.HasPrefix(line, "{"):
			cur = &function{}
			body.WriteString(line[1:])
			if m := definition.FindStringSubmatch(head.String()); m != nil {
				cur.name, cur.args = m[1], oneLine(m[2])
				if strings.HasPrefix(cur.name, "SYSCALL_DEFINE") {
					name, _, _ := strings.Cut(cur.args, ",")
					cur.name = "sys_" + name
				}
			}
		default:
			outside = append(outside, line)
			if macro || strings.HasPrefix(line, "#") {
				macro = strings.HasSuffix(strings.TrimRight(line, "\n"), "\\")
			} else if strings.HasPrefix(line, "}") || strings.HasSuffix(strings.TrimSpace(line), ";") && !strings.HasPrefix(line, "\t") {
				head.Reset()
			} else {
				head.WriteString(line)
			}
		}
	}
	return inside, slices.AppendSeq(outside, strings.Lines(body.String()))
}
