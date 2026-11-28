// Package dashboard is mcp-xray's live terminal view of a scan in
// progress, built on Bubble Tea (https://github.com/charmbracelet/bubbletea).
// It consumes a scan.Event stream (see scan.Options.OnEvent) rather than
// a finished report.Result, which is why it's its own package instead of
// a report.Writer: report.Writer renders one Result once a scan is over,
// and the dashboard has to keep rendering while the scan is still
// running.
package dashboard

import (
	"fmt"
	"strings"

	"github.com/mbishflavien/mcp-xray/findings"
	"github.com/mbishflavien/mcp-xray/scan"

	tea "github.com/charmbracelet/bubbletea"
)

// Model is a tea.Model: Bubble Tea drives it through Init/Update/View.
// Its fields are built up incrementally - this is deliberately minimal
// for now, handling only the terminal EventScanDone.
type Model struct {
	events <-chan scan.Event

	serverName    string
	serverVersion string

	currentProbe string
	currentTool  string

	severityCounts [5]int // indexed by findings.Severity
	recentFindings []findings.Finding

	finished      bool
	finalFindings []findings.Finding
	finalErr      error
}

// NewModel returns a dashboard Model that will read from events until it
// sees scan.EventScanDone (or events is closed).
func NewModel(serverName, serverVersion string, events <-chan scan.Event) Model {
	return Model{serverName: serverName, serverVersion: serverVersion, events: events}
}

// maxRecentFindings caps how many Findings View shows at once. A scan
// against a schema with many fields (schema-fuzz's own maxSchemaFields
// bound is 200) could otherwise produce more Findings than any terminal
// has room to show meaningfully; keeping only the most recent ones is a
// deliberate, simple choice over adding a scrolling component this early.
const maxRecentFindings = 10

// eventMsg wraps one scan.Event as a tea.Msg.
type eventMsg scan.Event

// channelClosedMsg means events was closed without an EventScanDone - a
// defensive case so the dashboard still terminates cleanly rather than
// hanging forever.
type channelClosedMsg struct{}

// waitForEvent reads exactly one scan.Event off ch and returns it as a
// tea.Msg - the standard Bubble Tea pattern for consuming an external
// channel. Update re-issues this after every non-terminal event, so the
// model keeps draining the channel one message at a time; it's not
// re-issued once the model is finished, since there's nothing more to
// read either way (Run has already returned by then).
func waitForEvent(ch <-chan scan.Event) tea.Cmd {
	return func() tea.Msg {
		e, ok := <-ch
		if !ok {
			return channelClosedMsg{}
		}
		return eventMsg(e)
	}
}

func (m Model) Init() tea.Cmd {
	return waitForEvent(m.events)
}

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		switch msg.String() {
		case "q", "ctrl+c":
			// Quitting is always allowed, not just once finished - the
			// operator can back out of a slow or hung scan at any time.
			return m, tea.Quit
		}
		return m, nil
	case eventMsg:
		switch msg.Kind {
		case scan.EventScanDone:
			m.finished = true
			m.finalFindings = msg.Findings
			m.finalErr = msg.Err
			return m, nil
		case scan.EventProbeStarted:
			m.currentProbe = msg.ProbeID
			m.currentTool = ""
		case scan.EventToolStarted:
			m.currentProbe = msg.ProbeID
			m.currentTool = msg.Tool
		case scan.EventProbeFinished:
			m.currentTool = ""
		case scan.EventFinding:
			m.severityCounts[msg.Finding.Severity]++
			m.recentFindings = append(m.recentFindings, msg.Finding)
			if len(m.recentFindings) > maxRecentFindings {
				m.recentFindings = m.recentFindings[len(m.recentFindings)-maxRecentFindings:]
			}
		}
		return m, waitForEvent(m.events)
	case channelClosedMsg:
		m.finished = true
		return m, nil
	}
	return m, nil
}

func (m Model) View() string {
	var b strings.Builder

	switch {
	case m.finished:
		fmt.Fprintf(&b, "scan complete: %d finding(s)\n", len(m.finalFindings))
		if m.finalErr != nil {
			fmt.Fprintf(&b, "probe error: %v\n", m.finalErr)
		}
	case m.currentProbe == "":
		b.WriteString("scanning...\n")
	case m.currentTool != "":
		fmt.Fprintf(&b, "running: %s on %s\n", m.currentProbe, m.currentTool)
	default:
		fmt.Fprintf(&b, "running: %s\n", m.currentProbe)
	}

	fmt.Fprintf(&b, "findings: critical=%d high=%d medium=%d low=%d info=%d\n",
		m.severityCounts[findings.Critical], m.severityCounts[findings.High],
		m.severityCounts[findings.Medium], m.severityCounts[findings.Low],
		m.severityCounts[findings.Info])

	for _, f := range m.recentFindings {
		fmt.Fprintf(&b, "  [%s] %s: %s\n", f.Severity, f.Target, f.Title)
	}

	return b.String()
}
