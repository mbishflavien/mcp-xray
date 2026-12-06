// Command mcp-xray connects to an MCP server, introspects it, and runs
// security probes against what it finds.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/mbishflavien/mcp-xray/builtinprobes"
	"github.com/mbishflavien/mcp-xray/dashboard"
	"github.com/mbishflavien/mcp-xray/findings"
	"github.com/mbishflavien/mcp-xray/internal/buildinfo"
	"github.com/mbishflavien/mcp-xray/internal/inspector"
	"github.com/mbishflavien/mcp-xray/internal/safety"
	"github.com/mbishflavien/mcp-xray/probe"
	"github.com/mbishflavien/mcp-xray/report"
	"github.com/mbishflavien/mcp-xray/scan"

	tea "github.com/charmbracelet/bubbletea"
)

// version is mcp-xray's own version (see buildinfo.Version), kept as a
// short local name for -version and report.Result.ToolVersion.
const version = buildinfo.Version

// repeatableFlag collects every occurrence of a flag that can be given
// more than once, such as -allow-tool or -header.
type repeatableFlag []string

func (f *repeatableFlag) String() string { return strings.Join(*f, ",") }
func (f *repeatableFlag) Set(value string) error {
	*f = append(*f, value)
	return nil
}

func main() {
	code, err := run(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "mcp-xray:", errorForTerminal(err))
		os.Exit(1)
	}
	os.Exit(code)
}

// errorForTerminal renders err for stderr with report.SanitizeForTerminal
// applied - errors here routinely carry text from the server under test
// (a tool name, a JSON-RPC error message, an HTTP redirect target), and
// that's the same attacker-controlled text the report itself already
// refuses to print raw. An errors.Join'd error is sanitized one member
// at a time and kept one per line, so the only line breaks that survive
// are the ones mcp-xray itself put there.
func errorForTerminal(err error) string {
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		parts := make([]string, 0, len(joined.Unwrap()))
		for _, e := range joined.Unwrap() {
			parts = append(parts, errorForTerminal(e))
		}
		return strings.Join(parts, "\n")
	}
	return report.SanitizeForTerminal(err.Error())
}

// run parses args, runs the scan, and returns the process exit code the
// --fail-on threshold implies. It returns a non-nil error only for a
// usage/setup failure (bad flags, can't connect, etc.), which main()
// reports and always exits 1 for.
func run(args []string) (int, error) {
	// -version must work completely on its own - "mcp-xray -version",
	// no "-- <command>" required - so it's handled before the "--"
	// split below, which otherwise makes that mandatory. Scanning stops
	// at "--" so a server given a literal -version argument of its own
	// (mcp-xray -- some-server -version) is never misread as mcp-xray's
	// own flag.
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "-version" || a == "--version" {
			fmt.Fprintf(os.Stdout, "mcp-xray %s\n", version)
			return 0, nil
		}
	}

	fs := flag.NewFlagSet("mcp-xray", flag.ContinueOnError)
	fs.Bool("version", false, "print mcp-xray's version and exit")
	format := fs.String("format", "text", "report format: text, json, or sarif")
	failOn := fs.String("fail-on", "none", "exit with status 1 if a finding at or above this severity exists (none, info, low, medium, high, critical)")
	timeout := fs.Duration("timeout", 5*time.Second, "per-call timeout for each probe request")
	allowDestructive := fs.Bool("allow-destructive", false, "disable the destructive-tool-name safety gate entirely")
	var allowTools repeatableFlag
	fs.Var(&allowTools, "allow-tool", "allow calling this tool even if its name looks destructive (repeatable)")
	url := fs.String("url", "", "connect to an MCP server over HTTP at this URL, instead of starting a command over stdio")
	var headers repeatableFlag
	fs.Var(&headers, "header", `send this header ("Name: value") with every HTTP request; only valid with -url (repeatable)`)
	insecureSkipTLSVerify := fs.Bool("insecure-skip-tls-verify", false, "disable TLS certificate verification for -url (dangerous: only for a server you control using a self-signed certificate)")
	probeIDs := fs.String("probes", "", "comma-separated probe IDs to run, e.g. prompt-injection,auth-bypass (default: all of rate-limit, schema-fuzz, auth-bypass, prompt-injection)")
	dashboardMode := fs.Bool("dashboard", false, "show a live terminal dashboard of the scan in progress, instead of a one-shot report")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "usage: mcp-xray [flags] -- <command to start the MCP server> [args...]")
		fmt.Fprintln(fs.Output(), "       mcp-xray [flags] -url <http(s) endpoint> --")
		fs.PrintDefaults()
	}

	splitAt := indexOf(args, "--")
	if splitAt < 0 {
		return 0, fmt.Errorf("usage: mcp-xray [flags] -- <command to start the MCP server> [args...]")
	}
	if err := fs.Parse(args[:splitAt]); err != nil {
		return 0, err
	}
	serverCmd := args[splitAt+1:]

	if *url == "" && len(serverCmd) == 0 {
		return 0, fmt.Errorf("no server command given after -- (or pass -url to connect over HTTP instead)")
	}
	if *url != "" && len(serverCmd) > 0 {
		return 0, fmt.Errorf("-url and a command after -- are mutually exclusive; give exactly one")
	}
	if *url == "" {
		if len(headers) > 0 {
			return 0, fmt.Errorf("-header only applies to -url; it has no effect on a stdio command")
		}
		if *insecureSkipTLSVerify {
			return 0, fmt.Errorf("-insecure-skip-tls-verify only applies to -url; it has no effect on a stdio command")
		}
	}

	if *dashboardMode && *format != "text" {
		return 0, fmt.Errorf("-dashboard and -format are mutually exclusive; the dashboard replaces the one-shot report entirely")
	}

	parsedHeaders, err := inspector.ParseHeaderFlags(headers)
	if err != nil {
		return 0, err
	}

	outputFormat, err := report.ParseFormat(*format)
	if err != nil {
		return 0, err
	}
	failOnSeverity, failOnSet, err := report.ParseFailOn(*failOn)
	if err != nil {
		return 0, err
	}

	// RateLimit runs first, deliberately: it only ever sends benign,
	// valid-looking arguments, so its burst (and the latency it measures)
	// gets a clean, still-fresh connection. Running it after schema-fuzz
	// or auth-bypass would mean its baseline measurements - and its own
	// crash detection - could be muddied by whatever those adversarial
	// probes already did to the target first.
	// PromptInjection runs last: it makes one single benign call per
	// tool, the same cost profile as auth-bypass/schema-fuzz's own calls,
	// and (unlike RateLimit) has no connection-freshness concern of its
	// own to protect.
	allProbes := []probe.Probe{
		builtinprobes.RateLimit(),
		builtinprobes.SchemaFuzz(),
		builtinprobes.AuthBypass(),
		builtinprobes.PromptInjection(),
	}

	probes, err := selectProbes(allProbes, *probeIDs)
	if err != nil {
		return 0, err
	}

	ctx, cancel := runContext()
	defer cancel()

	var session *inspector.Session
	if *url != "" {
		session, err = inspector.ConnectHTTP(ctx, *url, *timeout, inspector.HTTPConfig{
			Headers:               parsedHeaders,
			InsecureSkipTLSVerify: *insecureSkipTLSVerify,
		})
	} else {
		session, err = inspector.ConnectCommand(ctx, serverCmd[0], serverCmd[1:]...)
	}
	if err != nil {
		return 0, err
	}
	defer session.Close()

	capSnap, err := session.Snapshot(ctx)
	if err != nil {
		return 0, fmt.Errorf("introspect server: %w", err)
	}
	snap := probe.Snapshot{
		ServerName:    capSnap.ServerName,
		ServerVersion: capSnap.ServerVersion,
		Tools:         capSnap.Tools,
		Resources:     capSnap.Resources,
		Prompts:       capSnap.Prompts,
	}

	policy := safety.NewKeywordPolicy()
	policy.AllowAll = *allowDestructive
	policy.Allowlist = make(map[string]bool, len(allowTools))
	for _, name := range allowTools {
		policy.Allowlist[name] = true
	}

	var findingsOut []findings.Finding
	var scanErr error
	if *dashboardMode {
		// The dashboard observes the exact same scan.Runner through
		// Options.OnEvent instead of report.WriterFor's one-shot Result;
		// the final (findings, scanErr) pair it hands back feeds the
		// same --fail-on/stderr logic below as the non-dashboard path,
		// so the dashboard changes nothing about what's reported, only
		// how the scan looks while it's running.
		//
		// The scan runs under its own cancelable ctx so quitting the
		// dashboard early actually stops it: otherwise the runner
		// goroutine would carry on calling the target's tools after the
		// operator asked it to stop - blocked forever on a full events
		// channel nobody reads anymore, or still mid-scan when the
		// deferred session.Close pulls the connection out from under it.
		scanCtx, cancelScan := context.WithCancel(ctx)
		defer cancelScan()
		events := make(chan scan.Event, 256)
		runner := scan.NewRunner(probes, scan.Options{
			CallTimeout: *timeout,
			Policy:      policy,
			OnEvent: func(e scan.Event) {
				select {
				case events <- e:
				case <-scanCtx.Done():
				}
			},
		})
		runnerDone := make(chan struct{})
		go func() {
			defer close(runnerDone)
			runner.Run(scanCtx, session, snap)
			close(events)
		}()

		finalModel, err := tea.NewProgram(dashboard.NewModel(snap.ServerName, snap.ServerVersion, events)).Run()
		if err != nil {
			cancelScan()
			<-runnerDone
			return 0, fmt.Errorf("dashboard: %w", err)
		}
		m := finalModel.(dashboard.Model)
		if !m.Finished() {
			// Quit mid-scan: FinalFindings is empty, not "no findings",
			// and --fail-on must not be judged on it.
			cancelScan()
			<-runnerDone
			return 0, errScanIncomplete
		}
		findingsOut, scanErr = m.FinalFindings(), m.FinalErr()
	} else {
		runner := scan.NewRunner(probes, scan.Options{
			CallTimeout: *timeout,
			Policy:      policy,
		})
		findingsOut, scanErr = runner.Run(ctx, session, snap)
	}
	if scanErr != nil {
		fmt.Fprintln(os.Stderr, "mcp-xray: probe error:", errorForTerminal(scanErr))
	}

	if *dashboardMode {
		if ctx.Err() != nil {
			return 0, errScanIncomplete
		}
		return report.ExitCode(findingsOut, failOnSeverity, failOnSet), nil
	}

	writer, err := report.WriterFor(outputFormat)
	if err != nil {
		return 0, err
	}
	if err := writer.Write(os.Stdout, report.Result{
		ServerName:    snap.ServerName,
		ServerVersion: snap.ServerVersion,
		Findings:      findingsOut,
		ToolVersion:   version,
	}); err != nil {
		return 0, fmt.Errorf("write report: %w", err)
	}

	// An interrupted scan still gets its partial report written above -
	// whatever was found is worth seeing - but it must never exit 0 on
	// the strength of it: --fail-on judged only the tools that happened
	// to run before Ctrl-C, so a CI gate would otherwise pass a scan that
	// never looked at the rest of the server.
	if ctx.Err() != nil {
		return 0, errScanIncomplete
	}
	return report.ExitCode(findingsOut, failOnSeverity, failOnSet), nil
}

// runContext returns the ctx a scan runs under: canceled on Ctrl-C. A
// var so tests can substitute one they cancel themselves mid-scan, since
// delivering a real os.Interrupt to the test process isn't portable.
var runContext = func() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt)
}

// selectProbes narrows all to the comma-separated IDs in spec, keeping
// all's own order (which is deliberate - see where it's built) no matter
// what order spec lists them in. An empty spec selects everything. An
// unknown ID is an error rather than silently ignored: a typo in
// "-probes promt-injection" should never turn into a scan that quietly
// ran nothing and reported "no findings".
func selectProbes(all []probe.Probe, spec string) ([]probe.Probe, error) {
	if strings.TrimSpace(spec) == "" {
		return all, nil
	}
	known := make(map[string]bool, len(all))
	ids := make([]string, 0, len(all))
	for _, p := range all {
		known[p.ID()] = true
		ids = append(ids, p.ID())
	}
	want := map[string]bool{}
	for _, id := range strings.Split(spec, ",") {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if !known[id] {
			return nil, fmt.Errorf("-probes: unknown probe %q (known: %s)", id, strings.Join(ids, ", "))
		}
		want[id] = true
	}
	if len(want) == 0 {
		return nil, fmt.Errorf("-probes: no probe IDs given")
	}
	var out []probe.Probe
	for _, p := range all {
		if want[p.ID()] {
			out = append(out, p)
		}
	}
	return out, nil
}

// errScanIncomplete is returned (and so exits 1) whenever a scan stops
// before every probe has run, whatever --fail-on would have said about
// the findings collected so far.
var errScanIncomplete = errors.New("scan interrupted before it finished; any report above is incomplete")

func indexOf(args []string, target string) int {
	for i, a := range args {
		if a == target {
			return i
		}
	}
	return -1
}
