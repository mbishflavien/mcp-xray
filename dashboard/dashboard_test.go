package dashboard

import (
	"errors"
	"strings"
	"testing"

	"github.com/mbishflavien/mcp-xray/findings"
	"github.com/mbishflavien/mcp-xray/scan"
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

func TestUpdateIgnoresOtherEventKinds(t *testing.T) {
	m := NewModel("srv", "1.0.0", nil)
	updated, _ := m.Update(eventMsg{Kind: scan.EventProbeStarted, ProbeID: "p"})
	m = updated.(Model)

	if m.finished {
		t.Error("a non-EventScanDone event should not mark the model finished")
	}
}
