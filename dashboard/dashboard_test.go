package dashboard

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mbishflavien/mcp-xray/findings"
	"github.com/mbishflavien/mcp-xray/scan"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"
)

// TestMain disables ANSI color rendering for every test in this package,
// so View()'s assertions can check for plain substrings regardless of
// whether the test runner's stdout happens to look like a color terminal.
func TestMain(m *testing.M) {
	lipgloss.SetColorProfile(termenv.Ascii)
	os.Exit(m.Run())
}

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
	if !strings.Contains(m.View(), "boom") {
		t.Errorf("View() = %q, want it to surface the probe error", m.View())
	}
}

// TestFinishedIsFalseWhenQuitMidScan confirms quitting before the scan
// ends leaves Finished() false, so main can tell an aborted scan from a
// completed one with zero findings.
func TestFinishedIsFalseWhenQuitMidScan(t *testing.T) {
	m := NewModel("srv", "1.0.0", nil)
	m = apply(m, eventMsg{Kind: scan.EventProbeStarted, ProbeID: "schema-fuzz"})
	updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("q")})
	m = updated.(Model)
	if m.Finished() {
		t.Error("Finished() = true after quitting mid-scan, want false")
	}

	m = apply(m, eventMsg{Kind: scan.EventScanDone})
	if !m.Finished() {
		t.Error("Finished() = false after EventScanDone, want true")
	}
}

func TestFinishedViewShowsFindingCountWithNoError(t *testing.T) {
	m := NewModel("srv", "1.0.0", nil)
	m = apply(m, eventMsg{Kind: scan.EventScanDone, Findings: []findings.Finding{{Title: "a"}, {Title: "b"}}})

	view := m.View()
	if !strings.Contains(view, "2 finding") {
		t.Errorf("View() = %q, want it to show the total finding count", view)
	}
	if strings.Contains(view, "probe error") {
		t.Errorf("View() = %q, want no error line when EventScanDone.Err is nil", view)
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

	// Init batches waitForEvent with the ticker (tick() blocks for a full
	// tickInterval before returning), so run every sub-cmd concurrently
	// and take whichever produces an eventMsg - that one has to be
	// waitForEvent, since there's data waiting on the channel.
	batch, ok := cmd().(tea.BatchMsg)
	if !ok {
		t.Fatalf("Init()'s cmd produced %#v, want a tea.BatchMsg", cmd())
	}
	msgs := make(chan tea.Msg, len(batch))
	for _, sub := range batch {
		go func(c tea.Cmd) { msgs <- c() }(sub)
	}

	timeout := time.After(2 * time.Second)
	for range batch {
		select {
		case msg := <-msgs:
			if got, ok := msg.(eventMsg); ok {
				if got.ProbeID != "p" {
					t.Errorf("waitForEvent produced %#v, want the event pushed onto the channel", got)
				}
				return
			}
		case <-timeout:
			t.Fatal("timed out waiting for an eventMsg from Init()'s batch")
		}
	}
	t.Fatal("no sub-command in Init()'s batch produced an eventMsg")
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

func TestFinalFindingsAndErrAreNilBeforeFinished(t *testing.T) {
	m := NewModel("srv", "1.0.0", nil)
	if m.FinalFindings() != nil {
		t.Errorf("FinalFindings() before finished = %v, want nil", m.FinalFindings())
	}
	if m.FinalErr() != nil {
		t.Errorf("FinalErr() before finished = %v, want nil", m.FinalErr())
	}
}

func TestFinalFindingsAndErrReflectEventScanDone(t *testing.T) {
	m := NewModel("srv", "1.0.0", nil)
	want := []findings.Finding{{Title: "a"}}
	wantErr := errors.New("boom")
	m = apply(m, eventMsg{Kind: scan.EventScanDone, Findings: want, Err: wantErr})

	if len(m.FinalFindings()) != 1 || m.FinalFindings()[0].Title != "a" {
		t.Errorf("FinalFindings() = %v, want %v", m.FinalFindings(), want)
	}
	if m.FinalErr() == nil || m.FinalErr().Error() != "boom" {
		t.Errorf("FinalErr() = %v, want %v", m.FinalErr(), wantErr)
	}
}

func TestUpdateQuitsOnQ(t *testing.T) {
	m := NewModel("srv", "1.0.0", nil)
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("q")})
	if cmd == nil {
		t.Fatal("Update() on 'q' returned a nil cmd, want tea.Quit")
	}
}

func TestUpdateQuitsOnCtrlC(t *testing.T) {
	m := NewModel("srv", "1.0.0", nil)
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	if cmd == nil {
		t.Fatal("Update() on ctrl+c returned a nil cmd, want tea.Quit")
	}
}

func TestUpdateQuitAllowedEvenWhileRunning(t *testing.T) {
	m := NewModel("srv", "1.0.0", nil)
	m = apply(m, eventMsg{Kind: scan.EventProbeStarted, ProbeID: "slow-probe"})
	if m.finished {
		t.Fatal("test setup: model should not be finished yet")
	}
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("q")})
	if cmd == nil {
		t.Error("Update() on 'q' while a scan is still running: want tea.Quit, got nil cmd")
	}
}

func TestInitStartsTheTicker(t *testing.T) {
	m := NewModel("srv", "1.0.0", make(chan scan.Event))
	if m.Init() == nil {
		t.Fatal("Init() returned a nil cmd, want one that starts both waitForEvent and the ticker")
	}
}

func TestUpdateOnTickAdvancesElapsedAndReissuesTick(t *testing.T) {
	m := NewModel("srv", "1.0.0", nil)
	m.startTime = time.Now().Add(-5 * time.Second)

	updated, cmd := m.Update(tickMsg(time.Now()))
	m = updated.(Model)

	if cmd == nil {
		t.Error("Update() on tickMsg while running returned a nil cmd, want the next tick")
	}
	if m.elapsed.Round(time.Second) != 5*time.Second {
		t.Errorf("elapsed = %v, want ~5s", m.elapsed)
	}
	if !strings.Contains(m.View(), "5s") {
		t.Errorf("View() = %q, want it to show the elapsed time", m.View())
	}
}

func TestUpdateOnSpinnerTickReissuesWhileRunning(t *testing.T) {
	m := NewModel("srv", "1.0.0", nil)

	_, cmd := m.Update(m.spin.Tick())
	if cmd == nil {
		t.Error("Update() on the spinner's own tick while running returned a nil cmd, want the next spin")
	}
}

func TestUpdateOnSpinnerTickDoesNothingOnceFinished(t *testing.T) {
	m := NewModel("srv", "1.0.0", nil)
	m = apply(m, eventMsg{Kind: scan.EventScanDone})

	_, cmd := m.Update(m.spin.Tick())
	if cmd != nil {
		t.Error("Update() on a spinner tick once finished returned a non-nil cmd, want nil")
	}
}

func TestFinishedViewShowsADoneMarkerNotASpinner(t *testing.T) {
	m := NewModel("srv", "1.0.0", nil)
	m = apply(m, eventMsg{Kind: scan.EventScanDone})

	if !strings.Contains(m.View(), "complete") {
		t.Errorf("View() = %q, want it to say the scan is complete", m.View())
	}
}

func TestUpdateOnTickDoesNothingOnceFinished(t *testing.T) {
	m := NewModel("srv", "1.0.0", nil)
	m = apply(m, eventMsg{Kind: scan.EventScanDone})

	_, cmd := m.Update(tickMsg(time.Now()))
	if cmd != nil {
		t.Error("Update() on tickMsg once finished returned a non-nil cmd, want nil - no point ticking further")
	}
}

// TestViewSanitizesAttackerControlledFields confirms a control character
// embedded in the server name, the running tool's name, or a Finding's
// Target/Title never reaches the rendered view unsanitized - all of
// these ultimately come from the server being scanned, which this
// tool's whole threat model assumes may be malicious.
func TestViewSanitizesAttackerControlledFields(t *testing.T) {
	evil := "\x1b[31minjected\x07"

	m := NewModel("srv"+evil, "1.0.0"+evil, nil)
	m = apply(m, eventMsg{Kind: scan.EventProbeStarted, ProbeID: "p"})
	m = apply(m, eventMsg{Kind: scan.EventToolStarted, ProbeID: "p", Tool: "tool" + evil})
	m = apply(m, eventMsg{Kind: scan.EventFinding, Finding: findings.Finding{
		Severity: findings.High,
		Target:   "target" + evil,
		Title:    "title" + evil,
	}})

	if strings.Contains(m.View(), evil) {
		t.Errorf("View() = %q, want the control characters stripped", m.View())
	}
	// The surrounding text should still survive sanitization intact.
	for _, want := range []string{"srv", "tool", "target", "title"} {
		if !strings.Contains(m.View(), want) {
			t.Errorf("View() = %q, want it to still contain %q after sanitizing", m.View(), want)
		}
	}
}

func TestViewSanitizesProbeError(t *testing.T) {
	m := NewModel("srv", "1.0.0", nil)
	m = apply(m, eventMsg{Kind: scan.EventScanDone, Err: errors.New("boom\x1b[31m!")})

	if strings.Contains(m.View(), "\x1b") {
		t.Errorf("View() = %q, want the probe error's control characters stripped", m.View())
	}
	if !strings.Contains(m.View(), "boom") {
		t.Errorf("View() = %q, want the probe error's text to survive sanitization", m.View())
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

func TestUpdateCountsFindingsBySeverity(t *testing.T) {
	m := NewModel("srv", "1.0.0", nil)
	m = apply(m, eventMsg{Kind: scan.EventFinding, Finding: findings.Finding{Severity: findings.High, Title: "a"}})
	m = apply(m, eventMsg{Kind: scan.EventFinding, Finding: findings.Finding{Severity: findings.High, Title: "b"}})
	m = apply(m, eventMsg{Kind: scan.EventFinding, Finding: findings.Finding{Severity: findings.Low, Title: "c"}})

	if m.severityCounts[findings.High] != 2 {
		t.Errorf("High count = %d, want 2", m.severityCounts[findings.High])
	}
	if m.severityCounts[findings.Low] != 1 {
		t.Errorf("Low count = %d, want 1", m.severityCounts[findings.Low])
	}
	if !strings.Contains(m.View(), "high=2") || !strings.Contains(m.View(), "low=1") {
		t.Errorf("View() = %q, want it to show the severity counts", m.View())
	}
	for _, title := range []string{"a", "b", "c"} {
		if !strings.Contains(m.View(), title) {
			t.Errorf("View() = %q, want it to list finding %q", m.View(), title)
		}
	}
}

func TestRecentFindingsIsCapped(t *testing.T) {
	m := NewModel("srv", "1.0.0", nil)
	for i := range maxRecentFindings + 5 {
		m = apply(m, eventMsg{Kind: scan.EventFinding, Finding: findings.Finding{Title: fmt.Sprintf("finding-%d", i)}})
	}

	if len(m.recentFindings) != maxRecentFindings {
		t.Fatalf("len(recentFindings) = %d, want %d", len(m.recentFindings), maxRecentFindings)
	}
	// The oldest findings should have been dropped, keeping the most
	// recent maxRecentFindings.
	if m.recentFindings[0].Title != "finding-5" {
		t.Errorf("recentFindings[0] = %q, want %q (the oldest surviving one)", m.recentFindings[0].Title, "finding-5")
	}
	if last := m.recentFindings[len(m.recentFindings)-1]; last.Title != "finding-14" {
		t.Errorf("last recentFinding = %q, want %q", last.Title, "finding-14")
	}
}
