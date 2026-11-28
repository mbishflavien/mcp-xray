package dashboard

import (
	"errors"
	"strings"
	"testing"

	"github.com/mbishflavien/mcp-xray/findings"
	"github.com/mbishflavien/mcp-xray/scan"

	tea "github.com/charmbracelet/bubbletea"
)

func TestNewModelStartsUnfinished(t *testing.T) {
	m := NewModel("srv", "1.0.0", nil)
	if m.finished {
		t.Error("a freshly created Model should not be finished")
	}
	if !strings.Contains(m.View(), "scanning") {
		t.Errorf("View() = %q, want it to indicate scanning is in progress", m.View())
	}
}

func TestUpdateOnScanDoneMarksFinished(t *testing.T) {
	m := NewModel("srv", "1.0.0", nil)
	wantFindings := []findings.Finding{{ProbeID: "p", Title: "t"}}
	wantErr := errors.New("boom")

	updated, cmd := m.Update(eventMsg{Kind: scan.EventScanDone, Findings: wantFindings, Err: wantErr})
	m = updated.(Model)

	if cmd != nil {
		t.Error("Update() on EventScanDone returned a non-nil cmd, want nil")
	}
	if !m.finished {
		t.Error("Update() on EventScanDone did not mark the model finished")
	}
	if len(m.finalFindings) != 1 || m.finalFindings[0].Title != "t" {
		t.Errorf("finalFindings = %v, want %v", m.finalFindings, wantFindings)
	}
	if m.finalErr == nil || m.finalErr.Error() != "boom" {
		t.Errorf("finalErr = %v, want %v", m.finalErr, wantErr)
	}
	if !strings.Contains(m.View(), "complete") {
		t.Errorf("View() = %q, want it to indicate the scan is complete", m.View())
	}
}

func TestUpdateOnChannelClosedMarksFinished(t *testing.T) {
	m := NewModel("srv", "1.0.0", nil)
	updated, _ := m.Update(channelClosedMsg{})
	m = updated.(Model)

	if !m.finished {
		t.Error("Update() on channelClosedMsg did not mark the model finished")
	}
}

func TestInitReadsFromTheEventsChannel(t *testing.T) {
	ch := make(chan scan.Event, 1)
	ch <- scan.Event{Kind: scan.EventProbeStarted, ProbeID: "p"}

	m := NewModel("srv", "1.0.0", ch)
	cmd := m.Init()
	if cmd == nil {
		t.Fatal("Init() returned a nil cmd, want one that reads from events")
	}

	msg := cmd()
	got, ok := msg.(eventMsg)
	if !ok || got.ProbeID != "p" {
		t.Errorf("Init()'s cmd produced %#v, want the event pushed onto the channel", msg)
	}
}

func TestUpdateReissuesWaitForEventAfterANonTerminalEvent(t *testing.T) {
	ch := make(chan scan.Event, 1)
	m := NewModel("srv", "1.0.0", ch)

	_, cmd := m.Update(eventMsg{Kind: scan.EventProbeStarted, ProbeID: "p"})
	if cmd == nil {
		t.Fatal("Update() on a non-terminal event returned a nil cmd, want one that keeps reading")
	}

	ch <- scan.Event{Kind: scan.EventToolStarted, Tool: "greet"}
	msg := cmd()
	got, ok := msg.(eventMsg)
	if !ok || got.Tool != "greet" {
		t.Errorf("re-issued cmd produced %#v, want the next event on the channel", msg)
	}
}

func TestUpdateDoesNotReissueWaitForEventOnceFinished(t *testing.T) {
	m := NewModel("srv", "1.0.0", nil)
	_, cmd := m.Update(eventMsg{Kind: scan.EventScanDone})
	if cmd != nil {
		t.Error("Update() on EventScanDone returned a non-nil cmd, want nil - there's nothing left to read")
	}
}

func TestUpdateIgnoresOtherEventKinds(t *testing.T) {
	m := NewModel("srv", "1.0.0", nil)
	updated, _ := m.Update(eventMsg{Kind: scan.EventProbeStarted, ProbeID: "p"})
	m = updated.(Model)

	if m.finished {
		t.Error("a non-EventScanDone event should not mark the model finished")
	}
}

func apply(m Model, msg tea.Msg) Model {
	updated, _ := m.Update(msg)
	return updated.(Model)
}

func TestUpdateTracksCurrentProbeAndTool(t *testing.T) {
	m := NewModel("srv", "1.0.0", nil)

	m = apply(m, eventMsg{Kind: scan.EventProbeStarted, ProbeID: "rate-limit"})
	if m.currentProbe != "rate-limit" || m.currentTool != "" {
		t.Errorf("after ProbeStarted: probe=%q tool=%q, want probe=%q tool=\"\"", m.currentProbe, m.currentTool, "rate-limit")
	}
	if !strings.Contains(m.View(), "rate-limit") {
		t.Errorf("View() = %q, want it to mention the running probe", m.View())
	}

	m = apply(m, eventMsg{Kind: scan.EventToolStarted, ProbeID: "rate-limit", Tool: "greet"})
	if m.currentTool != "greet" {
		t.Errorf("after ToolStarted: tool=%q, want %q", m.currentTool, "greet")
	}
	if !strings.Contains(m.View(), "greet") {
		t.Errorf("View() = %q, want it to mention the running tool", m.View())
	}

	m = apply(m, eventMsg{Kind: scan.EventProbeFinished, ProbeID: "rate-limit"})
	if m.currentTool != "" {
		t.Errorf("after ProbeFinished: tool=%q, want \"\" (no tool in progress)", m.currentTool)
	}
}
