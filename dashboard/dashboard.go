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
	"time"

	"github.com/mbishflavien/mcp-xray/findings"
	"github.com/mbishflavien/mcp-xray/report"
	"github.com/mbishflavien/mcp-xray/scan"

	"github.com/charmbracelet/bubbles/spinner"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

var (
	headerStyle = lipgloss.NewStyle().Bold(true)
	footerStyle = lipgloss.NewStyle().Faint(true)
)

// severityStyle colors a Finding line by how serious it is, most severe
// drawing the most attention - critical/high in red (critical also bold),
// medium in yellow, low/info in a dimmer color, matching the usual CLI
// convention of red-means-worst.
func severityStyle(sev findings.Severity) lipgloss.Style {
	switch sev {
	case findings.Critical:
		return lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("9"))
	case findings.High:
		return lipgloss.NewStyle().Foreground(lipgloss.Color("1"))
	case findings.Medium:
		return lipgloss.NewStyle().Foreground(lipgloss.Color("3"))
	case findings.Low:
		return lipgloss.NewStyle().Foreground(lipgloss.Color("6"))
	default:
		return lipgloss.NewStyle().Foreground(lipgloss.Color("8"))
	}
}

// tickInterval is how often the elapsed-time display updates. A full
// second is plenty for a human-readable clock and keeps the ticker from
// doing any meaningful work between redraws.
const tickInterval = time.Second

// Model is a tea.Model: Bubble Tea drives it through Init/Update/View.
// Its fields are built up incrementally - this is deliberately minimal
// for now, handling only the terminal EventScanDone.
type Model struct {
	events <-chan scan.Event

	serverName    string
	serverVersion string

	startTime time.Time
	elapsed   time.Duration
	spin      spinner.Model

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
	return Model{
		serverName:    serverName,
		serverVersion: serverVersion,
		events:        events,
		startTime:     time.Now(),
		spin:          spinner.New(spinner.WithSpinner(spinner.Dot)),
	}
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

// tickMsg drives the elapsed-time display.
type tickMsg time.Time

func tick() tea.Cmd {
	return tea.Tick(tickInterval, func(t time.Time) tea.Msg { return tickMsg(t) })
}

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
	return tea.Batch(waitForEvent(m.events), tick(), m.spin.Tick)
}

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case spinner.TickMsg:
		if m.finished {
			return m, nil
		}
		var cmd tea.Cmd
		m.spin, cmd = m.spin.Update(msg)
		return m, cmd
	case tickMsg:
		if m.finished {
			return m, nil
		}
		m.elapsed = time.Time(msg).Sub(m.startTime)
		return m, tick()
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

// Finished reports whether the model saw the scan end (EventScanDone, or
// the events channel closing). False after the Bubble Tea program quits
// means the operator quit mid-scan: FinalFindings is then not a complete
// result, and a caller must not treat it as one.
func (m Model) Finished() bool { return m.finished }

// FinalFindings returns every Finding the scan produced, once the model
// has finished (see EventScanDone). Before then, it returns nil - a
// caller should only read this after the Bubble Tea program has quit.
func (m Model) FinalFindings() []findings.Finding { return m.finalFindings }

// FinalErr returns the scan's joined probe error (nil if every probe
// succeeded), once the model has finished. Before then, it returns nil.
func (m Model) FinalErr() error { return m.finalErr }

func (m Model) View() string {
	var b strings.Builder

	// ServerName/ServerVersion, the running tool's name, and every
	// rendered Finding field all ultimately come from the server being
	// scanned - which this tool's whole threat model assumes may be
	// malicious - so every one of them is sanitized the same way
	// report.Text()'s writer already sanitizes them for a static report,
	// before any of it reaches lipgloss. A live, constantly-redrawing
	// view is if anything a more direct target for a terminal-escape
	// injection than a one-shot report.
	serverName := report.SanitizeForTerminal(m.serverName)
	serverVersion := report.SanitizeForTerminal(m.serverVersion)
	currentTool := report.SanitizeForTerminal(m.currentTool)

	fmt.Fprintf(&b, "%s\n\n", headerStyle.Render(fmt.Sprintf("mcp-xray: %s %s", serverName, serverVersion)))

	switch {
	case m.finished:
		fmt.Fprintf(&b, "✓ scan complete (%s): %d finding(s)\n", m.elapsed.Round(time.Second), len(m.finalFindings))
		if m.finalErr != nil {
			fmt.Fprintf(&b, "probe error: %s\n", report.SanitizeForTerminal(m.finalErr.Error()))
		}
	case m.currentProbe == "":
		fmt.Fprintf(&b, "%s scanning... (%s)\n", m.spin.View(), m.elapsed.Round(time.Second))
	case currentTool != "":
		fmt.Fprintf(&b, "%s running: %s on %s (%s)\n", m.spin.View(), m.currentProbe, currentTool, m.elapsed.Round(time.Second))
	default:
		fmt.Fprintf(&b, "%s running: %s (%s)\n", m.spin.View(), m.currentProbe, m.elapsed.Round(time.Second))
	}

	fmt.Fprintf(&b, "findings: critical=%d high=%d medium=%d low=%d info=%d\n",
		m.severityCounts[findings.Critical], m.severityCounts[findings.High],
		m.severityCounts[findings.Medium], m.severityCounts[findings.Low],
		m.severityCounts[findings.Info])

	for _, f := range m.recentFindings {
		target := report.SanitizeForTerminal(f.Target)
		title := report.SanitizeForTerminal(f.Title)
		line := fmt.Sprintf("  [%s] %s: %s", f.Severity, target, title)
		b.WriteString(severityStyle(f.Severity).Render(line))
		b.WriteString("\n")
	}

	b.WriteString("\n")
	b.WriteString(footerStyle.Render("press q to quit"))
	b.WriteString("\n")

	return b.String()
}
