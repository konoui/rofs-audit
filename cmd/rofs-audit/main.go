// rofs-audit reports what would break if a container's root filesystem were
// read-only, without making it read-only.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/konoui/rofs-audit/internal/cgroup"
	"github.com/konoui/rofs-audit/internal/probe"
	"github.com/konoui/rofs-audit/internal/report"
	"github.com/konoui/rofs-audit/internal/selftest"
)

var version = "dev"

const (
	exitClean      = 0
	exitViolations = 1
	exitError      = 2 // the audit could not run, or its result is not reliable
)

const usage = `Usage:
  rofs-audit check                  verify that this kernel can be audited reliably
  rofs-audit run [flags]            check, then audit until interrupted
  rofs-audit ready                  exit with 0 if "run" is auditing in this container
  rofs-audit version

Flags for run:
`

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) == 0 {
		args = []string{"help"}
	}
	switch args[0] {
	case selftest.WorkerArg:
		if len(args) != 3 {
			return fail(errors.New("internal command"))
		}
		return fail(selftest.Worker(args[1], args[2]))
	case "check":
		return check()
	case "run":
		return audit(args[1:])
	case "ready":
		return ready()
	case "version":
		fmt.Println(version)
		return exitClean
	}
	fmt.Fprint(os.Stderr, usage)
	flags, _ := auditFlags()
	flags.PrintDefaults()
	return exitError
}

func fail(err error) int {
	if err == nil {
		return exitClean
	}
	fmt.Fprintln(os.Stderr, "rofs-audit:", err)
	return exitError
}

func check() int {
	p, err := probe.Start(false)
	if err != nil {
		return fail(err)
	}
	defer p.Close()
	warnNewKernel()
	results, err := selftest.Run(p, true, "", func(probe.Event) {})
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "OPERATION\tREAD-ONLY\tWRITABLE\tRECORDED\tRESULT")
	var unexpected []string
	for _, r := range results {
		verdict := "ok"
		if r.Unexpected() {
			unexpected = append(unexpected, r.Op)
		}
		if r.Skipped() {
			verdict = "skipped"
		} else if r.Missed() {
			verdict = "MISSED"
		} else if r.Extra() {
			verdict = "ok (over-reported)"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%t\t%s\n", r.Op, r.ReadOnly, r.Writable, r.Recorded, verdict)
	}
	w.Flush()
	if err != nil {
		return fail(err)
	}
	if len(unexpected) > 0 {
		return fail(fmt.Errorf("the self-test of \"run\" does not fit this kernel, which treats these operations differently: %s",
			strings.Join(unexpected, ", ")))
	}
	if code := fail(lossError(p)); code != exitClean {
		return code
	}
	fmt.Println("\nPASS: every operation that the read-only mount refused was recorded.")
	return exitClean
}

func lossError(p *probe.Probe) error {
	dropped, missed, err := p.Lost()
	if err != nil {
		return err
	}
	if dropped+missed > 0 {
		return fmt.Errorf("the result is not reliable, run the audit again: "+
			"%d operations did not fit in the event buffer, %d hook calls were skipped by the kernel", dropped, missed)
	}
	return nil
}

type auditOptions struct {
	duration    time.Duration
	container   string
	sidecar     bool
	json        bool
	interval    time.Duration
	size        int
	selftestDir string
}

func auditFlags() (*flag.FlagSet, *auditOptions) {
	o := &auditOptions{}
	f := flag.NewFlagSet("run", flag.ContinueOnError)
	f.DurationVar(&o.duration, "duration", 0, "stop after this long (default: until interrupted)")
	f.StringVar(&o.container, "container", "", "only report containers whose ID or hostname contains this text")
	f.BoolVar(&o.sidecar, "sidecar", false, "only audit the Kubernetes pod or ECS task that rofs-audit runs in")
	f.BoolVar(&o.json, "json", false, "print the report as JSON, one object per line")
	f.DurationVar(&o.interval, "flush-interval", 5*time.Second, "print new violations this often")
	f.IntVar(&o.size, "flush-size", 1000, "print new violations earlier if there are this many new operations")
	f.StringVar(&o.selftestDir, "selftest-dir", "", "writable directory for the self-test (default: chosen automatically)")
	return f, o
}

func audit(args []string) int {
	flags, opts := auditFlags()
	if err := flags.Parse(args); err != nil {
		return exitError
	}
	if flags.NArg() > 0 {
		return fail(fmt.Errorf("unexpected argument %q", flags.Arg(0)))
	}
	if opts.interval < time.Second || opts.size < 1 {
		return fail(errors.New("--flush-interval must be at least 1s, and --flush-size at least 1"))
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	p, err := probe.Start(opts.sidecar)
	if err != nil {
		return fail(err)
	}
	defer p.Close()
	warnNewKernel()
	const cgroups = "/sys/fs/cgroup"
	found := cgroup.HasContainer(cgroups, opts.container)
	rep := report.New(opts.container, p)
	results, err := selftest.Run(p, false, opts.selftestDir, rep.Add)
	if err != nil {
		return fail(err)
	}
	var skipped []string
	for _, r := range results {
		if r.Skipped() {
			skipped = append(skipped, r.Op)
		}
	}
	if len(skipped) > 0 {
		fmt.Fprintln(os.Stderr, "Not available to the self-test, so not tested:", strings.Join(skipped, ", "))
	}
	// This names the main thread, whichever thread runs this.
	if err := os.WriteFile("/proc/self/comm", []byte(readyName), 0); err != nil {
		return fail(err)
	}
	fmt.Fprintln(os.Stderr, "Self-test passed. Auditing; start the containers now.")

	if opts.duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opts.duration)
		defer cancel()
	}
	out := report.NewWriter(os.Stdout, opts.json)
	if err := collect(ctx, p, rep, out, opts); err != nil {
		return fail(err)
	}
	lossErr := lossError(p)
	rep.Complete = lossErr == nil
	if err := out.Entries(rep.Take(true)); err != nil {
		return fail(err)
	}
	if err := out.Result(rep); err != nil {
		return fail(err)
	}
	if !found && !rep.SawContainer() && !cgroup.HasContainer(cgroups, opts.container) {
		warnNoContainer(opts.container)
	}
	if lossErr != nil {
		return fail(lossErr)
	}
	if rep.HasViolations() {
		return exitViolations
	}
	return exitClean
}

// readyName is the process name while auditing. Unlike a file, it cannot show up
// in the audit.
const readyName = "rofs-audit:on"

// ready lets a container platform start the application after the audit.
func ready() int {
	names, _ := filepath.Glob("/proc/[0-9]*/comm")
	for _, name := range names {
		if comm, err := os.ReadFile(name); err == nil && strings.TrimSpace(string(comm)) == readyName {
			return exitClean
		}
	}
	return fail(errors.New("not auditing yet"))
}

func warnNoContainer(filter string) {
	what := "no container was found"
	if filter != "" {
		what = fmt.Sprintf("no container whose ID or hostname contains %q was found", filter)
	}
	fmt.Fprintf(os.Stderr, "rofs-audit: warning: %s; the audit may have covered nothing\n", what)
}

// collect adds events to rep until ctx ends, then stops recording and reads
// whatever is still buffered. Meanwhile it prints what it finds.
func collect(ctx context.Context, p *probe.Probe, rep *report.Report, out report.Writer, opts *auditOptions) error {
	stopped := make(chan error, 1)
	go func() {
		err := flushRegularly(ctx, p, rep, out, opts)
		stopped <- errors.Join(err, p.Detach(), p.Flush())
	}()
	if err := p.Drain(rep.Add); err != nil {
		return err
	}
	return <-stopped
}

func flushRegularly(ctx context.Context, p *probe.Probe, rep *report.Report, out report.Writer, opts *auditOptions) error {
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	last, lost := time.Now(), false
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
		if time.Since(last) < opts.interval && rep.Added() < opts.size {
			continue
		}
		last = time.Now()
		if err := out.Entries(rep.Take(false)); err != nil {
			return err
		}
		if !lost {
			if err := lossError(p); err != nil {
				lost = true
				fmt.Fprintln(os.Stderr, "rofs-audit: warning:", err)
			}
		}
	}
}
