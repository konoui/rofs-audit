// Command kernelcheck compares Linux source trees with the review behind
// docs/design.md. It fails if a tree reads the read-only mount flag in a place
// that nobody has reviewed, or if a hooked function has changed.
//
// It finds changes; whether a new place matters has to be decided by a person,
// who then adds it to reviewed.txt.
package main

import (
	"bytes"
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

// genericWords are only searched in code that is not specific to another
// filesystem: new errors, and callers of the hooks. The audit records what the
// callers do, but each one should be in the self-test if an application can
// reach it.
var genericWords = regexp.MustCompile(`\b(EROFS|mnt_want_write|mnt_want_write_file|do_dentry_open)\b`)
var generic = regexp.MustCompile(`^(fs/[^/]+|fs/overlayfs/.+|(mm|kernel|ipc|io_uring|security|net/unix)/.+)$`)

// hints quickly rule out files: each word above contains one of them.
var hints = [][]byte{
	[]byte("READONLY"), []byte("readonly"), []byte("want_write"), []byte("write_access"),
	[]byte("dentry_open"), []byte("security_file_open"), []byte("security_inode_permission"), []byte("EROFS"),
}

// hooks are the functions that bpf/audit.bpf.c attaches to, with the
// arguments that it expects.
var hooks = []struct{ file, name, args string }{
	{"fs/namespace.c", "mnt_want_write", "struct vfsmount *m"},
	{"fs/namespace.c", "mnt_want_write_file", "struct file *file"},
	{"security/security.c", "security_file_open", "struct file *file"},
	{"security/security.c", "security_inode_permission", "struct inode *inode, int mask"},
}

// orders lists calls that must follow each other in a function, because the
// hook is placed before or after the check.
var orders = []struct{ file, function, first, second string }{
	{"fs/open.c", "do_dentry_open", `(__mnt_want_write|file_get_write_access)\(`, `security_file_open\(`},
	{"fs/open.c", "do_faccessat", `inode_permission\(`, `__mnt_is_readonly\(`},
	{"fs/namei.c", "inode_permission", `do_inode_permission\(`, `security_inode_permission\(`},
	{"fs/namespace.c", "mnt_want_write", `sb_start_write\(`, `(__mnt_want_write|mnt_get_write_access)\(`},
	{"fs/namespace.c", "mnt_want_write_file", `sb_start_write\(`, `(__mnt_want_write_file|mnt_get_write_access_file)\(`},
}

// Without these the result would say nothing. The others are only reported.
var required = []string{"fs", "include", "ipc", "kernel", "mm", "security"}
var optional = []string{"block", "drivers", "init", "io_uring", "lib", "net", "virt"}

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
		if f := strings.Fields(line); len(f) >= 3 && f[0] != "#" {
			reviewed[strings.Join(f[:3], " ")] = true
		}
	}
	functions := map[string]function{} // "file name" -> definition, for hooks and orders
	seen := map[string]bool{}
	for _, d := range slices.Concat(required, optional) {
		if slices.Contains(missing, d) {
			continue
		}
		err := filepath.WalkDir(filepath.Join(root, d), func(path string, e fs.DirEntry, err error) error {
			if err != nil || !e.Type().IsRegular() || !strings.HasSuffix(path, ".c") && !strings.HasSuffix(path, ".h") {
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
			for _, f := range parse(string(src)) {
				if needed {
					functions[rel+" "+f.name] = f
				}
				words := flagReaders.FindAllString(f.body, -1)
				if generic.MatchString(rel) {
					words = append(words, genericWords.FindAllString(f.body, -1)...)
				}
				for _, w := range words {
					k := rel + " " + f.name + " " + w
					if !reviewed[k] && !seen[k] {
						problems = append(problems, "not reviewed: "+k)
					}
					seen[k] = true
				}
				// A caller in the same file could contain a copy of the hook.
				for _, h := range hooks {
					if rel == h.file && regexp.MustCompile(`\b`+h.name+`\(`).MatchString(f.body) {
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
		} else if f.args != h.args {
			problems = append(problems, fmt.Sprintf("%s: the arguments of %s are (%s), expected (%s)", h.file, h.name, f.args, h.args))
		}
	}
	for _, o := range orders {
		body := functions[o.file+" "+o.function].body
		a, b := regexp.MustCompile(o.first).FindStringIndex(body), regexp.MustCompile(o.second).FindStringIndex(body)
		if a == nil || b == nil || a[0] > b[0] {
			problems = append(problems, fmt.Sprintf("%s: %s does not call %s and then %s", o.file, o.function, o.first, o.second))
		}
	}
	return problems, missing, nil
}

type function struct{ name, args, body string }

var (
	comments   = regexp.MustCompile(`(?s)/\*.*?\*/|//[^\n]*`)
	definition = regexp.MustCompile(`(?s)\b(\w+)\(([^{}]*)\)[^(){};]*$`)
)

// parse splits C source into functions. It relies on the kernel's coding
// style: the braces around a function body are alone in the first column.
// Code outside of functions is ignored, except macros, which count as "-".
func parse(src string) []function {
	src = comments.ReplaceAllString(src, "")
	var out []function
	var head, macros strings.Builder
	var cur *function
	var body strings.Builder
	macro := false
	for line := range strings.Lines(src) {
		switch {
		case cur != nil:
			if strings.HasPrefix(line, "}") {
				cur.body = body.String()
				out = append(out, *cur)
				cur = nil
				head.Reset()
				continue
			}
			body.WriteString(line)
		case macro || strings.HasPrefix(line, "#"):
			macros.WriteString(line)
			macro = strings.HasSuffix(strings.TrimRight(line, "\n"), "\\")
		case strings.HasPrefix(line, "{"):
			cur = &function{name: "-"}
			body.Reset()
			if m := definition.FindStringSubmatch(head.String()); m != nil {
				cur.name, cur.args = m[1], strings.Join(strings.Fields(m[2]), " ")
				if strings.HasPrefix(cur.name, "SYSCALL_DEFINE") {
					name, _, _ := strings.Cut(cur.args, ",")
					cur.name = "sys_" + name
				}
			}
		case strings.HasPrefix(line, "}") || strings.HasSuffix(strings.TrimSpace(line), ";") && !strings.HasPrefix(line, "\t"):
			head.Reset()
		default:
			head.WriteString(line)
		}
	}
	return append(out, function{name: "-", body: macros.String()})
}
