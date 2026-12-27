package report

import "strings"

// Further names are reported as "*" once a directory has maxNames names, or maxBelow
// including the directories below it. Without a limit, an application that keeps creating
// files with new names would fill the report and the memory.
const (
	maxNames = 100
	maxBelow = 1000
)

// names are the paths seen in one container, as a tree.
type names struct {
	below map[string]*names
	seen  int  // names ever added at any depth below
	full  bool // everything below is reported as "*"
}

// fold returns path, or "<directory>/*" if too many names were seen in one of its
// directories.
func (n *names) fold(path string) string {
	var parents []*names // without the root directory, which only has the limit for itself
	for end := 0; end < len(path); {
		start := end
		if i := strings.IndexByte(path[start+1:], '/'); i >= 0 {
			end = start + 1 + i
		} else {
			end = len(path)
		}
		if start > 0 {
			parents = append(parents, n)
		}
		next := n.below[path[start:end]]
		if next == nil {
			if n.full || len(n.below) == maxNames {
				n.fill()
				return path[:start] + "/*"
			}
			if n.below == nil {
				n.below = map[string]*names{}
			}
			next = &names{}
			n.below[strings.Clone(path[start:end])] = next
			for _, p := range parents {
				p.seen++
			}
		}
		n = next
	}
	end := 0
	for _, p := range parents {
		end += 1 + strings.IndexByte(path[end+1:], '/')
		if p.seen > maxBelow {
			p.fill()
			return path[:end] + "/*"
		}
	}
	return path
}

func (n *names) fill() { n.below, n.full = nil, true }
