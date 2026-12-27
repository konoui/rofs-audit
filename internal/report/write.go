package report

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/konoui/rofs-audit/internal/cgroup"
)

// Writer prints violations as they are found, and the result at the end.
type Writer interface {
	Entries([]Entry) error
	Result(*Report) error
}

// NewWriter returns a Writer for people, or with asJSON one that prints one JSON
// object per line.
func NewWriter(w io.Writer, asJSON bool) Writer {
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		return jsonWriter{enc}
	}
	return &textWriter{w: w}
}

type jsonWriter struct{ enc *json.Encoder }

func (j jsonWriter) Entries(entries []Entry) error {
	for _, e := range entries {
		if err := j.enc.Encode(e); err != nil {
			return err
		}
	}
	return nil
}

func (j jsonWriter) Result(r *Report) error {
	verdict, _ := r.verdict()
	return j.enc.Encode(struct {
		Verdict     string        `json:"verdict"`
		Ignored     int           `json:"ignored_outside_containers"`
		Directories []Directories `json:"directories"`
	}{verdict, r.ignored, r.Directories()})
}

type textWriter struct {
	w      io.Writer
	widths []int // of the columns so far; empty before the first line
}

func (t *textWriter) Entries(entries []Entry) error {
	if len(entries) == 0 {
		return nil
	}
	var rows [][]string
	if t.widths == nil {
		rows = append(rows, []string{"CONTAINER", "HOSTNAME", "PID", "PROCESS", "EXECUTABLE", "PARENT", "OPERATION", "PATH", "COUNT"})
		t.widths = make([]int, len(rows[0]))
	}
	for _, e := range entries {
		rows = append(rows, []string{
			printable(short(e.Container)), orUnknown(e.Hostname), strconv.FormatUint(uint64(e.PID), 10),
			printable(e.Process), orUnknown(e.Executable), printable(e.Parent),
			e.Operation, orUnknown(e.Path), strconv.FormatUint(e.Count, 10)})
	}
	for _, row := range rows {
		for i, s := range row {
			t.widths[i] = max(t.widths[i], utf8.RuneCountInString(s))
		}
	}
	var b strings.Builder
	for _, row := range rows {
		last := len(row) - 1
		for i, s := range row[:last] {
			b.WriteString(s)
			b.WriteString(strings.Repeat(" ", t.widths[i]-utf8.RuneCountInString(s)+2))
		}
		b.WriteString(row[last] + "\n")
	}
	_, err := io.WriteString(t.w, b.String())
	return err
}

func (t *textWriter) Result(r *Report) error {
	var b strings.Builder
	if t.widths != nil {
		b.WriteString("\n")
	}
	if directories := r.Directories(); len(directories) > 0 {
		b.WriteString("Directories with these operations:\n")
		for _, d := range directories {
			fmt.Fprintf(&b, "  %s  %s ", printable(short(d.Container)), orUnknown(d.Hostname))
			for _, path := range d.Paths {
				b.WriteString(" " + printable(path))
			}
			b.WriteString("\n")
		}
		b.WriteString("\n")
	}
	if r.ignored > 0 {
		fmt.Fprintf(&b, "Ignored %d operations by the container runtime and other processes outside of containers.\n", r.ignored)
	}
	_, message := r.verdict()
	b.WriteString(message + "\n")
	_, err := io.WriteString(t.w, b.String())
	return err
}

// printable escapes control characters. Containers choose these names, so they
// must not be able to forge lines or send commands to the reader's terminal.
func printable(s string) string {
	q := strconv.Quote(s)
	return strings.ReplaceAll(q[1:len(q)-1], `\"`, `"`)
}

func orUnknown(s string) string { return printable(cmp.Or(s, "(unknown)")) }

func short(id string) string {
	if cgroup.ContainerID(id) == id && len(id) == 64 {
		return id[:12]
	}
	return id
}
