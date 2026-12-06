package scan

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/mbishflavien/mcp-xray/findings"
	"github.com/mbishflavien/mcp-xray/probe"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// fakeCaller records every call it actually receives, so tests can assert
// a blocked tool never reached it.
type fakeCaller struct {
	calls []string
}

func (f *fakeCaller) CallTool(_ context.Context, name string, _ map[string]any) (*mcp.CallToolResult, error) {
	f.calls = append(f.calls, name)
	return &mcp.CallToolResult{}, nil
}

// blockPolicy blocks every tool whose name is in blocked.
type blockPolicy struct {
	blocked map[string]bool
}

func (p *blockPolicy) Allow(tool *mcp.Tool) (bool, string) {
	if p.blocked[tool.Name] {
		return false, "blocked for test"
	}
	return true, ""
}

// fakeToolProbe calls its one tool once via the gated caller it's given,
// and reports a Finding for the Classify()'d outcome.
type fakeToolProbe struct {
	id      string
	wantErr error
}

func (p *fakeToolProbe) ID() string { return p.id }

func (p *fakeToolProbe) RunTool(ctx context.Context, tc probe.ToolContext) ([]findings.Finding, error) {
	result, err := tc.Caller.CallTool(ctx, tc.Tool.Name, nil)
	outcome := probe.Classify(result, err)
	finding := findings.Finding{ProbeID: p.id, Severity: outcome.Severity(), Title: outcome.String(), Target: tc.Tool.Name}
	return []findings.Finding{finding}, p.wantErr
}

// fakeServerProbe reports one fixed Finding, used to confirm ServerProbes
// run and their Findings are aggregated too.
type fakeServerProbe struct{ id string }

func (p *fakeServerProbe) ID() string { return p.id }

func (p *fakeServerProbe) RunServer(context.Context, probe.ServerContext) ([]findings.Finding, error) {
	return []findings.Finding{{ProbeID: p.id, Title: "server-wide"}}, nil
}

func testSnapshot() probe.Snapshot {
	return probe.Snapshot{
		Tools: []*mcp.Tool{
			{Name: "safe_tool"},
			{Name: "delete_all_records"},
		},
	}
}

func TestRunnerBlocksUnsafeTool(t *testing.T) {
	caller := &fakeCaller{}
	policy := &blockPolicy{blocked: map[string]bool{"delete_all_records": true}}
	runner := NewRunner([]probe.Probe{&fakeToolProbe{id: "fake"}}, Options{Policy: policy})

	found, err := runner.Run(context.Background(), caller, testSnapshot())
	if err != nil {
		t.Fatalf("Run() error: %v", err)
	}

	for _, name := range caller.calls {
		if name == "delete_all_records" {
			t.Fatal("the blocked tool was actually called")
		}
	}
	if len(caller.calls) != 1 || caller.calls[0] != "safe_tool" {
		t.Errorf("calls = %v, want exactly [safe_tool]", caller.calls)
	}

	var sawBlocked bool
	for _, f := range found {
		if f.Target == "delete_all_records" {
			sawBlocked = true
			if f.Title != probe.OutcomeSkippedUnsafe.String() {
				t.Errorf("blocked tool's finding title = %q, want %q", f.Title, probe.OutcomeSkippedUnsafe.String())
			}
		}
	}
	if !sawBlocked {
		t.Error("expected a finding for the blocked tool, got none")
	}
}

// strayCallProbe calls a hard-coded tool name instead of the one it was
// handed - the shape of a probe bug the gate must not let through.
type strayCallProbe struct{ target string }

func (p *strayCallProbe) ID() string { return "stray" }

func (p *strayCallProbe) RunServer(ctx context.Context, sc probe.ServerContext) ([]findings.Finding, error) {
	_, err := sc.Caller.CallTool(ctx, p.target, nil)
	return nil, err
}

// TestRunnerBlocksToolsMissingFromTheSnapshot confirms the gate fails
// closed: with a policy configured, a call naming a tool the server
// never advertised is blocked, not passed through unvetted.
func TestRunnerBlocksToolsMissingFromTheSnapshot(t *testing.T) {
	caller := &fakeCaller{}
	runner := NewRunner([]probe.Probe{&strayCallProbe{target: "drop_database"}}, Options{Policy: &blockPolicy{}})

	_, err := runner.Run(context.Background(), caller, testSnapshot())
	if len(caller.calls) != 0 {
		t.Errorf("calls = %v, want none: drop_database isn't in the snapshot", caller.calls)
	}
	if _, ok := errors.AsType[*probe.BlockedError](err); !ok {
		t.Errorf("Run() error = %v, want a *probe.BlockedError", err)
	}
}

// descriptionPolicy blocks any tool whose description is "destructive",
// standing in for an annotation-aware policy without depending on one.
type descriptionPolicy struct{}

func (descriptionPolicy) Allow(tool *mcp.Tool) (bool, string) {
	if tool.Description == "destructive" {
		return false, "described as destructive"
	}
	return true, ""
}

// TestRunnerChecksEverySnapshotEntryWithTheSameName confirms a server
// can't launder a blocked tool through the gate by advertising a benign
// duplicate of the same name ahead of it.
func TestRunnerChecksEverySnapshotEntryWithTheSameName(t *testing.T) {
	caller := &fakeCaller{}
	snap := probe.Snapshot{Tools: []*mcp.Tool{
		{Name: "cleanup", Description: "harmless"},
		{Name: "cleanup", Description: "destructive"},
	}}
	runner := NewRunner([]probe.Probe{&strayCallProbe{target: "cleanup"}}, Options{Policy: descriptionPolicy{}})

	_, err := runner.Run(context.Background(), caller, snap)
	if len(caller.calls) != 0 {
		t.Errorf("calls = %v, want none: one of the two \"cleanup\" entries is blocked", caller.calls)
	}
	if _, ok := errors.AsType[*probe.BlockedError](err); !ok {
		t.Errorf("Run() error = %v, want a *probe.BlockedError", err)
	}
}

// cancelingCaller cancels the scan's ctx on its first call, simulating
// Ctrl-C arriving mid-scan.
type cancelingCaller struct {
	fakeCaller
	cancel context.CancelFunc
}

func (c *cancelingCaller) CallTool(ctx context.Context, name string, args map[string]any) (*mcp.CallToolResult, error) {
	c.cancel()
	return c.fakeCaller.CallTool(ctx, name, args)
}

// TestRunnerStopsOnceTheContextIsDone confirms a canceled scan stops
// starting new calls and reports why, rather than grinding through
// every remaining probe x tool against a dead ctx.
func TestRunnerStopsOnceTheContextIsDone(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	caller := &cancelingCaller{cancel: cancel}
	runner := NewRunner([]probe.Probe{&fakeToolProbe{id: "a"}, &fakeToolProbe{id: "b"}}, Options{})

	_, err := runner.Run(ctx, caller, testSnapshot())
	if len(caller.calls) != 1 {
		t.Errorf("calls = %v, want exactly the one call that canceled the scan", caller.calls)
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("Run() error = %v, want it to wrap context.Canceled", err)
	}
}

// TestRunnerProbesEachToolNameOnce confirms a name the server advertises
// twice is probed once, not once per listing - while the gate still vets
// both listings (TestRunnerChecksEverySnapshotEntryWithTheSameName).
func TestRunnerProbesEachToolNameOnce(t *testing.T) {
	caller := &fakeCaller{}
	snap := probe.Snapshot{Tools: []*mcp.Tool{{Name: "a"}, {Name: "b"}, {Name: "a"}}}
	runner := NewRunner([]probe.Probe{&fakeToolProbe{id: "p"}}, Options{Policy: &blockPolicy{}})

	found, err := runner.Run(context.Background(), caller, snap)
	if err != nil {
		t.Fatalf("Run() error: %v", err)
	}
	if fmt.Sprint(caller.calls) != "[a b]" {
		t.Errorf("calls = %v, want [a b]", caller.calls)
	}
	if len(found) != 2 {
		t.Errorf("got %d findings, want 2 (one per distinct tool)", len(found))
	}
	if len(snap.Tools) != 3 {
		t.Errorf("Run() modified the caller's snapshot: %d tools, want 3", len(snap.Tools))
	}
}

func TestRunnerAggregatesServerProbes(t *testing.T) {
	caller := &fakeCaller{}
	runner := NewRunner([]probe.Probe{&fakeServerProbe{id: "server-wide-probe"}}, Options{})

	found, err := runner.Run(context.Background(), caller, testSnapshot())
	if err != nil {
		t.Fatalf("Run() error: %v", err)
	}
	if len(found) != 1 || found[0].Title != "server-wide" {
		t.Errorf("found = %v, want one server-wide finding", found)
	}
}

func TestRunnerOneProbeErrorDoesNotSuppressOthers(t *testing.T) {
	caller := &fakeCaller{}
	runner := NewRunner([]probe.Probe{
		&fakeToolProbe{id: "broken", wantErr: errors.New("boom")},
		&fakeToolProbe{id: "healthy"},
	}, Options{})

	found, err := runner.Run(context.Background(), caller, testSnapshot())
	if err == nil {
		t.Fatal("expected the broken probe's error to surface")
	}

	var healthyCount int
	for _, f := range found {
		if f.ProbeID == "healthy" {
			healthyCount++
		}
	}
	if healthyCount != len(testSnapshot().Tools) {
		t.Errorf("healthy probe produced %d findings, want %d (one per tool)", healthyCount, len(testSnapshot().Tools))
	}
}

func TestRunnerEmitsProbeStartedAndFinished(t *testing.T) {
	caller := &fakeCaller{}
	var kinds []EventKind
	runner := NewRunner([]probe.Probe{
		&fakeToolProbe{id: "tool-probe"},
		&fakeServerProbe{id: "server-probe"},
	}, Options{OnEvent: func(e Event) {
		if e.Kind == EventProbeStarted || e.Kind == EventProbeFinished {
			kinds = append(kinds, e.Kind)
		}
	}})

	if _, err := runner.Run(context.Background(), caller, testSnapshot()); err != nil {
		t.Fatalf("Run() error: %v", err)
	}

	want := []EventKind{EventProbeStarted, EventProbeFinished, EventProbeStarted, EventProbeFinished}
	if len(kinds) != len(want) {
		t.Fatalf("got %d events (%v), want %d", len(kinds), kinds, len(want))
	}
	for i, k := range want {
		if kinds[i] != k {
			t.Errorf("event %d = %v, want %v", i, kinds[i], k)
		}
	}
}

func TestRunnerEmitsToolStartedPerTool(t *testing.T) {
	caller := &fakeCaller{}
	var tools []string
	runner := NewRunner([]probe.Probe{&fakeToolProbe{id: "tool-probe"}}, Options{
		OnEvent: func(e Event) {
			if e.Kind == EventToolStarted {
				tools = append(tools, e.Tool)
			}
		},
	})

	if _, err := runner.Run(context.Background(), caller, testSnapshot()); err != nil {
		t.Fatalf("Run() error: %v", err)
	}

	want := []string{"safe_tool", "delete_all_records"}
	if len(tools) != len(want) {
		t.Fatalf("got tools %v, want %v", tools, want)
	}
	for i, name := range want {
		if tools[i] != name {
			t.Errorf("tools[%d] = %q, want %q", i, tools[i], name)
		}
	}
}

func TestRunnerEmitsFindingEvents(t *testing.T) {
	caller := &fakeCaller{}
	var fromToolProbe, fromServerProbe int
	runner := NewRunner([]probe.Probe{
		&fakeToolProbe{id: "tool-probe"},
		&fakeServerProbe{id: "server-probe"},
	}, Options{OnEvent: func(e Event) {
		if e.Kind != EventFinding {
			return
		}
		switch e.ProbeID {
		case "tool-probe":
			fromToolProbe++
		case "server-probe":
			fromServerProbe++
		}
	}})

	found, err := runner.Run(context.Background(), caller, testSnapshot())
	if err != nil {
		t.Fatalf("Run() error: %v", err)
	}

	if fromToolProbe != len(testSnapshot().Tools) {
		t.Errorf("got %d EventFinding from the tool probe, want %d (one per tool)", fromToolProbe, len(testSnapshot().Tools))
	}
	if fromServerProbe != 1 {
		t.Errorf("got %d EventFinding from the server probe, want 1", fromServerProbe)
	}
	if fromToolProbe+fromServerProbe != len(found) {
		t.Errorf("emitted %d EventFinding total, want exactly as many as Run returned (%d)", fromToolProbe+fromServerProbe, len(found))
	}
}

func TestRunnerEmitsScanDoneLast(t *testing.T) {
	caller := &fakeCaller{}
	var events []Event
	runner := NewRunner([]probe.Probe{
		&fakeToolProbe{id: "broken", wantErr: errors.New("boom")},
		&fakeToolProbe{id: "healthy"},
	}, Options{OnEvent: func(e Event) { events = append(events, e) }})

	found, err := runner.Run(context.Background(), caller, testSnapshot())
	if err == nil {
		t.Fatal("expected the broken probe's error to surface")
	}

	if len(events) == 0 || events[len(events)-1].Kind != EventScanDone {
		t.Fatalf("last event = %v, want EventScanDone last", events)
	}
	done := events[len(events)-1]
	if len(done.Findings) != len(found) {
		t.Errorf("EventScanDone.Findings has %d findings, want %d (Run's own return value)", len(done.Findings), len(found))
	}
	if done.Err == nil {
		t.Error("EventScanDone.Err = nil, want Run's joined error")
	}
	if done.Err.Error() != err.Error() {
		t.Errorf("EventScanDone.Err = %v, want %v", done.Err, err)
	}

	for _, e := range events[:len(events)-1] {
		if e.Kind == EventScanDone {
			t.Error("EventScanDone fired more than once, or before the end of Run")
		}
	}
}

func TestRunnerNilOnEventDoesNotPanic(t *testing.T) {
	caller := &fakeCaller{}
	runner := NewRunner([]probe.Probe{&fakeToolProbe{id: "fake"}}, Options{})
	if _, err := runner.Run(context.Background(), caller, testSnapshot()); err != nil {
		t.Fatalf("Run() error: %v", err)
	}
}

func TestEventKindString(t *testing.T) {
	cases := map[EventKind]string{
		EventProbeStarted:  "probe_started",
		EventToolStarted:   "tool_started",
		EventFinding:       "finding",
		EventProbeFinished: "probe_finished",
		EventScanDone:      "scan_done",
		EventKind(99):      "unknown",
	}
	for kind, want := range cases {
		if got := kind.String(); got != want {
			t.Errorf("%v.String() = %q, want %q", kind, got, want)
		}
	}
}
