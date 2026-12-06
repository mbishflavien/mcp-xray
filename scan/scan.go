// Package scan is mcp-xray's composition root: it runs a set of probes
// against a connected server's snapshot, gating every tool call through a
// SafetyPolicy so no probe can call a destructive-looking tool without an
// explicit opt-in. It is public so a binary built on top of mcp-xray (for
// example a future enterprise CLI) can reuse the same runner with its own
// probes, without forking anything under internal/.
package scan

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/mbishflavien/mcp-xray/findings"
	"github.com/mbishflavien/mcp-xray/probe"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// EventKind identifies what kind of thing happened during a Run, for a
// caller (for example the dashboard package's live view) that wants to
// observe a scan while it's still in progress rather than only seeing the
// final aggregated Findings.
type EventKind int

const (
	// EventProbeStarted fires once, right before a probe's first call.
	EventProbeStarted EventKind = iota
	// EventToolStarted fires before a ToolProbe's call against one tool.
	// ServerProbes have no per-tool granularity to report, so they never
	// emit this.
	EventToolStarted
	// EventFinding fires once per Finding, as soon as it's known. For a
	// ToolProbe this is effectively live (right after that tool's call
	// returns); a ServerProbe has no per-tool granularity in RunServer's
	// signature, so all of its Findings fire in one batch when RunServer
	// returns, not as they're discovered.
	EventFinding
	// EventProbeFinished fires once, after a probe's last call.
	EventProbeFinished
	// EventScanDone fires exactly once, as the very last Event, carrying
	// every Finding Run is about to return and its joined error (if any) -
	// so a consumer never needs a second channel or sentinel value to
	// know the scan is over.
	EventScanDone
)

func (k EventKind) String() string {
	switch k {
	case EventProbeStarted:
		return "probe_started"
	case EventToolStarted:
		return "tool_started"
	case EventFinding:
		return "finding"
	case EventProbeFinished:
		return "probe_finished"
	case EventScanDone:
		return "scan_done"
	default:
		return "unknown"
	}
}

// Event is one thing that happened during a Run, delivered synchronously
// to Options.OnEvent as it happens.
type Event struct {
	Kind EventKind
	// ProbeID is set for every Kind except EventScanDone.
	ProbeID string
	// Tool is set only for EventToolStarted - which tool the probe is
	// about to call.
	Tool string
	// Finding is set only for EventFinding.
	Finding findings.Finding
	// Findings and Err are set only for EventScanDone: Findings is every
	// Finding Run is about to return, and Err is Run's joined probe error
	// (nil if every probe succeeded).
	Findings []findings.Finding
	Err      error
}

// Options configures a Runner.
type Options struct {
	// CallTimeout is the default per-call timeout handed to every probe
	// via ToolContext/ServerContext. Probes may still impose their own,
	// tighter timeout.
	CallTimeout time.Duration
	// Policy gates every tool call. A nil Policy allows every call.
	Policy probe.SafetyPolicy
	// OnEvent, if non-nil, is called synchronously from within Run as
	// each Event happens - a consumer (for example the dashboard
	// package) can observe a scan in progress rather than only seeing
	// the final aggregated Findings once Run returns. Nil by default, so
	// existing callers see no change in behavior.
	OnEvent func(Event)
}

// Runner runs a fixed set of probes against a target server.
type Runner struct {
	probes []probe.Probe
	opts   Options
}

// NewRunner returns a Runner that will run every given probe.
func NewRunner(probes []probe.Probe, opts Options) *Runner {
	return &Runner{probes: probes, opts: opts}
}

// Run calls every ToolProbe once per tool in snap and every ServerProbe
// once, aggregating their Findings. A probe returning an error does not
// abort the run: its error is joined into the returned error and every
// other probe still runs.
func (r *Runner) Run(ctx context.Context, caller probe.ToolCaller, snap probe.Snapshot) ([]findings.Finding, error) {
	// The gate vets against every advertised entry (see findTools), but
	// probes run against each tool name once: a server listing a name
	// twice would otherwise get every probe's calls - and report every
	// finding - twice over.
	gated := &gatedCaller{real: caller, policy: r.opts.Policy, snap: snap}
	snap.Tools = uniqueToolsByName(snap.Tools)

	var all []findings.Finding
	var errs []error

probes:
	for _, p := range r.probes {
		// Once ctx is done (Ctrl-C, or a caller's deadline), stop
		// starting new work: every remaining probe x tool would otherwise
		// still spin up its sandbox and attempt a call, each failing on
		// the dead ctx and burying the one error that matters - that the
		// scan was cut short - under hundreds of identical ones.
		if ctx.Err() != nil {
			errs = append(errs, fmt.Errorf("scan stopped early: %w", ctx.Err()))
			break
		}
		if tp, ok := p.(probe.ToolProbe); ok {
			r.emit(Event{Kind: EventProbeStarted, ProbeID: p.ID()})
			for _, tool := range snap.Tools {
				if ctx.Err() != nil {
					r.emit(Event{Kind: EventProbeFinished, ProbeID: p.ID()})
					errs = append(errs, fmt.Errorf("scan stopped early: %w", ctx.Err()))
					break probes
				}
				r.emit(Event{Kind: EventToolStarted, ProbeID: p.ID(), Tool: tool.Name})
				tc := probe.ToolContext{
					Caller:      gated,
					Tool:        tool,
					Snapshot:    snap,
					CallTimeout: r.opts.CallTimeout,
				}
				found, err := tp.RunTool(ctx, tc)
				all = append(all, found...)
				for _, f := range found {
					r.emit(Event{Kind: EventFinding, ProbeID: p.ID(), Finding: f})
				}
				if err != nil {
					errs = append(errs, fmt.Errorf("%s/%s: %w", p.ID(), tool.Name, err))
				}
			}
			r.emit(Event{Kind: EventProbeFinished, ProbeID: p.ID()})
		}
		if sp, ok := p.(probe.ServerProbe); ok {
			r.emit(Event{Kind: EventProbeStarted, ProbeID: p.ID()})
			sc := probe.ServerContext{
				Caller:      gated,
				Snapshot:    snap,
				CallTimeout: r.opts.CallTimeout,
			}
			found, err := sp.RunServer(ctx, sc)
			all = append(all, found...)
			// RunServer's signature has no per-tool granularity to report,
			// so these fire all at once here rather than streaming in as
			// they're discovered - see EventFinding's doc comment.
			for _, f := range found {
				r.emit(Event{Kind: EventFinding, ProbeID: p.ID(), Finding: f})
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", p.ID(), err))
			}
			r.emit(Event{Kind: EventProbeFinished, ProbeID: p.ID()})
		}
	}

	joined := errors.Join(errs...)
	r.emit(Event{Kind: EventScanDone, Findings: all, Err: joined})
	return all, joined
}

// emit calls Options.OnEvent if one was given; a no-op otherwise, so
// every call site in Run stays unconditional.
func (r *Runner) emit(e Event) {
	if r.opts.OnEvent != nil {
		r.opts.OnEvent(e)
	}
}

// uniqueToolsByName returns tools with every repeated name after its
// first occurrence dropped, preserving order. It returns a new slice, so
// the caller's snapshot (and the gate's copy of it) is left untouched.
func uniqueToolsByName(tools []*mcp.Tool) []*mcp.Tool {
	seen := make(map[string]bool, len(tools))
	out := make([]*mcp.Tool, 0, len(tools))
	for _, t := range tools {
		if !seen[t.Name] {
			seen[t.Name] = true
			out = append(out, t)
		}
	}
	return out
}

// gatedCaller wraps a real probe.ToolCaller so every call is checked
// against a SafetyPolicy first. This is the single enforcement point:
// every probe gets it for free through ToolContext.Caller/ServerContext.Caller
// without needing to know a SafetyPolicy exists.
type gatedCaller struct {
	real   probe.ToolCaller
	policy probe.SafetyPolicy
	snap   probe.Snapshot
}

// The gate fails closed: a call naming a tool that isn't in the snapshot
// is blocked rather than waved through. A SafetyPolicy can only judge a
// tool it can see (its name, its annotations), so a name with no
// snapshot entry is exactly the case it can't vouch for. Letting it
// through ungated would mean a probe bug that calls the wrong name - in
// a built-in probe, or a third-party one built on this package - skips
// the destructive-tool gate entirely.
func (g *gatedCaller) CallTool(ctx context.Context, name string, args map[string]any) (*mcp.CallToolResult, error) {
	if g.policy != nil {
		tools := g.findTools(name)
		if len(tools) == 0 {
			return nil, &probe.BlockedError{Tool: name, Reason: "not in the server's advertised tool list, so the safety policy can't vet it"}
		}
		for _, tool := range tools {
			if ok, reason := g.policy.Allow(tool); !ok {
				return nil, &probe.BlockedError{Tool: name, Reason: reason}
			}
		}
	}
	return g.real.CallTool(ctx, name, args)
}

// findTools returns every snapshot entry named name. Normally that's at
// most one, but nothing stops a server from advertising the same name
// twice with different annotations or descriptions - and a call by name
// reaches whichever one the server decides it means. So every entry has
// to pass the policy, not just the first: otherwise listing a harmless-
// looking duplicate ahead of a destructiveHint: true entry would launder
// the destructive one through the gate.
func (g *gatedCaller) findTools(name string) []*mcp.Tool {
	var out []*mcp.Tool
	for _, t := range g.snap.Tools {
		if t.Name == name {
			out = append(out, t)
		}
	}
	return out
}
