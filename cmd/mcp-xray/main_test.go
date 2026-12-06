package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mbishflavien/mcp-xray/probe"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// captureStdout temporarily redirects os.Stdout (run() writes its report
// there directly, not to an injectable io.Writer) and returns a function
// that restores it and returns everything written.
func captureStdout(t *testing.T) func() string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe() error: %v", err)
	}
	os.Stdout = w

	done := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		io.Copy(&buf, r)
		done <- buf.String()
	}()

	return func() string {
		w.Close()
		os.Stdout = old
		return <-done
	}
}

// TestErrorForTerminalSanitizesServerText confirms escape sequences and
// newlines inside an error (which routinely quotes server-controlled
// text) are stripped, while an errors.Join'd error keeps exactly one
// line per member.
func TestErrorForTerminalSanitizesServerText(t *testing.T) {
	err := errors.Join(
		fmt.Errorf("schema-fuzz/evil\x1b]52;c;cHduZWQ=\x07tool: boom"),
		fmt.Errorf("auth-bypass/x: server said line one\nmcp-xray: fake line"),
	)
	got := errorForTerminal(err)
	if strings.ContainsRune(got, 0x1b) || strings.ContainsRune(got, 0x07) {
		t.Errorf("errorForTerminal() kept an escape/bell byte: %q", got)
	}
	lines := strings.Split(got, "\n")
	if len(lines) != 2 {
		t.Fatalf("errorForTerminal() = %d lines, want 2 (one per joined error): %q", len(lines), got)
	}
	if strings.HasPrefix(lines[1], "mcp-xray:") {
		t.Errorf("a newline inside an error message forged its own line: %q", lines[1])
	}
}

// idProbe is a probe that only has an ID, enough for selectProbes.
type idProbe string

func (p idProbe) ID() string { return string(p) }

func TestSelectProbes(t *testing.T) {
	all := []probe.Probe{idProbe("a"), idProbe("b"), idProbe("c")}
	ids := func(ps []probe.Probe) string {
		var out []string
		for _, p := range ps {
			out = append(out, p.ID())
		}
		return strings.Join(out, ",")
	}

	for spec, want := range map[string]string{
		"":         "a,b,c",
		"c,a":      "a,c", // keeps the canonical order, not the flag's
		" b , b ,": "b",
	} {
		got, err := selectProbes(all, spec)
		if err != nil || ids(got) != want {
			t.Errorf("selectProbes(%q) = (%s, %v), want (%s, nil)", spec, ids(got), err, want)
		}
	}
	for _, spec := range []string{"a,typo", ","} {
		if _, err := selectProbes(all, spec); err == nil {
			t.Errorf("selectProbes(%q): want an error, got nil", spec)
		}
	}
}

// TestRunProbesFlagLimitsTheScan confirms -probes really restricts which
// probes run against a live server, and that an unknown ID fails before
// anything is contacted.
func TestRunProbesFlagLimitsTheScan(t *testing.T) {
	var calls atomic.Int64
	mcpServer := mcp.NewServer(&mcp.Implementation{Name: "e2e-test-server", Version: "1.0.0"}, nil)
	mcp.AddTool(mcpServer, &mcp.Tool{Name: "greet", Description: "say hi"},
		func(_ context.Context, _ *mcp.CallToolRequest, args e2eGreetArgs) (*mcp.CallToolResult, any, error) {
			calls.Add(1)
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "Hi " + args.Name}}}, nil, nil
		})
	srv := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return mcpServer }, nil))
	defer srv.Close()

	if _, err := run([]string{"-probes", "prompt-injection,nope", "-url", srv.URL, "--"}); err == nil || !strings.Contains(err.Error(), "nope") {
		t.Errorf("run() with an unknown probe: want an error naming it, got %v", err)
	}
	if calls.Load() != 0 {
		t.Fatalf("an invalid -probes still called the server %d times", calls.Load())
	}

	restore := captureStdout(t)
	_, err := run([]string{"-timeout", "5s", "-format", "json", "-probes", "prompt-injection", "-url", srv.URL, "--"})
	restore()
	if err != nil {
		t.Fatalf("run() error: %v", err)
	}
	// prompt-injection makes exactly one benign call per tool; any of
	// the other probes would have made several.
	if calls.Load() != 1 {
		t.Errorf("server saw %d tool calls, want exactly 1 from prompt-injection alone", calls.Load())
	}
}

func TestRunRequiresEitherURLOrCommand(t *testing.T) {
	_, err := run([]string{"--"})
	if err == nil {
		t.Fatal("run() with neither -url nor a command: want an error, got nil")
	}
	if !strings.Contains(err.Error(), "no server command") {
		t.Errorf("error = %q, want it to mention a missing server command", err)
	}
}

func TestRunRejectsURLAndCommandTogether(t *testing.T) {
	_, err := run([]string{"-url", "http://localhost:1", "--", "echo", "hi"})
	if err == nil {
		t.Fatal("run() with both -url and a command: want an error, got nil")
	}
	if !strings.Contains(err.Error(), "mutually exclusive") {
		t.Errorf("error = %q, want it to mention they're mutually exclusive", err)
	}
}

func TestRunRejectsMissingDoubleDash(t *testing.T) {
	_, err := run([]string{"-url", "http://localhost:1"})
	if err == nil {
		t.Fatal("run() with no -- at all: want an error, got nil")
	}
}

func TestRunRejectsHeaderWithoutURL(t *testing.T) {
	_, err := run([]string{"-header", "Authorization: Bearer x", "--", "echo", "hi"})
	if err == nil {
		t.Fatal("run() with -header but no -url: want an error, got nil")
	}
	if !strings.Contains(err.Error(), "-header") {
		t.Errorf("error = %q, want it to mention -header", err)
	}
}

func TestRunRejectsMalformedHeaderBeforeConnecting(t *testing.T) {
	_, err := run([]string{"-url", "http://localhost:1", "-header", "no-colon", "--"})
	if err == nil {
		t.Fatal("run() with a malformed -header value: want an error, got nil")
	}
	if !strings.Contains(err.Error(), "':'") {
		t.Errorf("error = %q, want it to mention the missing ':' separator", err)
	}
}

func TestRunRejectsInsecureSkipTLSVerifyWithoutURL(t *testing.T) {
	_, err := run([]string{"-insecure-skip-tls-verify", "--", "echo", "hi"})
	if err == nil {
		t.Fatal("run() with -insecure-skip-tls-verify but no -url: want an error, got nil")
	}
	if !strings.Contains(err.Error(), "-insecure-skip-tls-verify") {
		t.Errorf("error = %q, want it to mention -insecure-skip-tls-verify", err)
	}
}

// TestRunRejectsBadURLScheme confirms a -url with an unsupported scheme
// fails before run() ever tries to connect, surfacing
// inspector.ConnectHTTP's own validation through the CLI.
func TestRunRejectsBadURLScheme(t *testing.T) {
	_, err := run([]string{"-url", "ftp://example.com", "--"})
	if err == nil {
		t.Fatal("run() with a non-HTTP -url scheme: want an error, got nil")
	}
	if !strings.Contains(err.Error(), "scheme") {
		t.Errorf("error = %q, want it to mention the unsupported scheme", err)
	}
}

type e2eGreetArgs struct {
	Name string `json:"name" jsonschema:"the person to greet"`
}

// TestRunConnectsOverHTTP runs the full run() path end to end against a
// real MCP server reached over HTTP via -url, the same dispatch the
// manual example-server -http verification already confirmed by hand -
// this locks it in as a permanent regression test.
func TestRunConnectsOverHTTP(t *testing.T) {
	mcpServer := mcp.NewServer(&mcp.Implementation{Name: "e2e-test-server", Version: "1.0.0"}, nil)
	mcp.AddTool(mcpServer, &mcp.Tool{Name: "greet", Description: "say hi"},
		func(_ context.Context, _ *mcp.CallToolRequest, args e2eGreetArgs) (*mcp.CallToolResult, any, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "Hi " + args.Name}}}, nil, nil
		})
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return mcpServer }, nil)
	srv := httptest.NewServer(handler)
	defer srv.Close()

	restore := captureStdout(t)
	code, err := run([]string{"-timeout", "5s", "-url", srv.URL, "--"})
	output := restore()

	if err != nil {
		t.Fatalf("run() error: %v", err)
	}
	if code != 0 {
		t.Errorf("run() exit code = %d, want 0", code)
	}
	if !strings.Contains(output, "e2e-test-server") {
		t.Errorf("output = %q, want it to mention the server name", output)
	}
}

// TestRunInterruptedScanNeverExitsZero confirms a scan cut short (as by
// Ctrl-C) fails with errScanIncomplete even when --fail-on, judging only
// the partial findings, would have passed - while still writing the
// partial report.
func TestRunInterruptedScanNeverExitsZero(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	old := runContext
	runContext = func() (context.Context, context.CancelFunc) { return ctx, cancel }
	t.Cleanup(func() { runContext = old })

	mcpServer := mcp.NewServer(&mcp.Implementation{Name: "e2e-test-server", Version: "1.0.0"}, nil)
	mcp.AddTool(mcpServer, &mcp.Tool{Name: "greet", Description: "say hi"},
		func(_ context.Context, _ *mcp.CallToolRequest, args e2eGreetArgs) (*mcp.CallToolResult, any, error) {
			cancel() // the operator hits Ctrl-C as soon as the first probe call lands
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "Hi " + args.Name}}}, nil, nil
		})
	srv := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return mcpServer }, nil))
	defer srv.Close()

	restore := captureStdout(t)
	_, err := run([]string{"-timeout", "5s", "-fail-on", "critical", "-url", srv.URL, "--"})
	output := restore()

	if !errors.Is(err, errScanIncomplete) {
		t.Errorf("run() error = %v, want errScanIncomplete", err)
	}
	if !strings.Contains(output, "e2e-test-server") {
		t.Errorf("output = %q, want the partial report still written", output)
	}
}

// TestRunSARIFIncludesToolVersion confirms a real -format sarif run
// carries mcp-xray's own version through to the report, not just the
// -version flag's own standalone print.
func TestRunSARIFIncludesToolVersion(t *testing.T) {
	mcpServer := mcp.NewServer(&mcp.Implementation{Name: "e2e-test-server", Version: "1.0.0"}, nil)
	mcp.AddTool(mcpServer, &mcp.Tool{Name: "greet", Description: "say hi"},
		func(_ context.Context, _ *mcp.CallToolRequest, args e2eGreetArgs) (*mcp.CallToolResult, any, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "Hi " + args.Name}}}, nil, nil
		})
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return mcpServer }, nil)
	srv := httptest.NewServer(handler)
	defer srv.Close()

	restore := captureStdout(t)
	_, err := run([]string{"-timeout", "5s", "-format", "sarif", "-url", srv.URL, "--"})
	output := restore()

	if err != nil {
		t.Fatalf("run() error: %v", err)
	}
	if !strings.Contains(output, `"version": "`+version+`"`) {
		t.Errorf("output = %q, want driver.version to be %q", output, version)
	}
}

// TestRunVersionWorksAloneWithNoCommand confirms -version doesn't
// require the usual "-- <command>" (or -url) that every other
// invocation needs.
func TestRunVersionWorksAloneWithNoCommand(t *testing.T) {
	restore := captureStdout(t)
	code, err := run([]string{"-version"})
	output := restore()

	if err != nil {
		t.Fatalf("run() error: %v", err)
	}
	if code != 0 {
		t.Errorf("run() exit code = %d, want 0", code)
	}
	if !strings.Contains(output, version) {
		t.Errorf("output = %q, want it to contain the version %q", output, version)
	}
}

// TestRunVersionStopsScanningAtDoubleDash confirms a literal -version
// passed to the *target* server (after --) is never misread as
// mcp-xray's own flag: "some-server" isn't a real command, so this
// must fail trying to start it, not succeed with a version print
// (code 0, nil error) the way a misread -version would.
func TestRunVersionStopsScanningAtDoubleDash(t *testing.T) {
	code, err := run([]string{"--", "some-server", "-version"})
	if err == nil && code == 0 {
		t.Fatal("run() treated -version (after --, meant for the target) as its own flag")
	}
}

func TestRunRejectsDashboardWithNonDefaultFormat(t *testing.T) {
	_, err := run([]string{"-dashboard", "-format", "json", "--", "echo", "hi"})
	if err == nil {
		t.Fatal("run() with -dashboard and a non-default -format: want an error, got nil")
	}
	if !strings.Contains(err.Error(), "mutually exclusive") {
		t.Errorf("error = %q, want it to mention they're mutually exclusive", err)
	}
}
