package report

import (
	"cmp"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode"

	"github.com/mbishflavien/mcp-xray/findings"
)

type textWriter struct{}

// Text returns a Writer that renders a human-readable report.
func Text() Writer { return textWriter{} }

func (textWriter) Write(w io.Writer, r Result) error {
	if _, err := fmt.Fprintf(w, "%s %s\n", SanitizeForTerminal(r.ServerName), SanitizeForTerminal(r.ServerVersion)); err != nil {
		return err
	}
	if len(r.Findings) == 0 {
		_, err := fmt.Fprintln(w, "no findings")
		return err
	}
	if _, err := fmt.Fprintf(w, "%d finding(s): %s\n\n", len(r.Findings), severitySummary(r.Findings)); err != nil {
		return err
	}
	// Most severe first, so a critical finding is the first thing a
	// reader sees instead of being buried under a page of info lines.
	// Stable, so findings of equal severity keep the scan's own order.
	sorted := slices.Clone(r.Findings)
	slices.SortStableFunc(sorted, func(a, b findings.Finding) int { return cmp.Compare(b.Severity, a.Severity) })
	for _, f := range sorted {
		if _, err := fmt.Fprintf(w, "[%s] %s: %s\n", f.Severity, SanitizeForTerminal(f.Target), SanitizeForTerminal(f.Title)); err != nil {
			return err
		}
		if f.Detail != "" {
			if _, err := fmt.Fprintf(w, "    %s\n", SanitizeForTerminal(f.Detail)); err != nil {
				return err
			}
		}
		if f.Evidence != "" {
			if _, err := fmt.Fprintf(w, "    evidence: %s\n", SanitizeForTerminal(f.Evidence)); err != nil {
				return err
			}
		}
	}
	return nil
}

// severitySummary counts findings per severity, most severe first,
// omitting severities with none: "1 critical, 3 high, 2 low".
func severitySummary(fs []findings.Finding) string {
	var counts [findings.Critical + 1]int
	for _, f := range fs {
		if f.Severity >= findings.Info && f.Severity <= findings.Critical {
			counts[f.Severity]++
		}
	}
	var parts []string
	for sev := findings.Critical; sev >= findings.Info; sev-- {
		if counts[sev] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[sev], sev))
		}
	}
	return strings.Join(parts, ", ")
}

// SanitizeForTerminal strips control characters (ANSI/terminal escape
// sequences, embedded newlines, etc.) from text before it's printed.
// ServerName/ServerVersion/Target/Evidence all ultimately come from the
// MCP server mcp-xray is scanning - a server under test is exactly the
// thing this tool assumes may be malicious or compromised, and printing
// its output verbatim to a terminal would let it inject escape sequences
// (which some terminals interpret as commands, e.g. OSC 52 clipboard
// writes) or forge fake-looking additional report lines via embedded
// newlines. JSON and SARIF output don't need this: encoding/json already
// escapes every control character. Exported so other terminal-rendering
// code (for example the dashboard package's live view) can reuse it
// instead of duplicating the same stripping logic.
//
// "Control characters" here goes beyond the C0/C1 controls (Cc) to the
// invisible format characters (Cf) and Unicode's own line and paragraph
// separators (Zl, Zp). Cf includes the bidirectional overrides and
// isolates (U+202A-U+202E, U+2066-U+2069): with them, a server can make a
// line render in a different order than its bytes - the "Trojan Source"
// trick - so a tool name or evidence string can visually swap what a
// reviewer reads, for example making a finding look like it belongs to a
// different tool. U+2028/U+2029 start a new line in some terminals and
// would bring back exactly the forged-report-line problem stripping
// '\n' exists to prevent.
func SanitizeForTerminal(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return -1
		}
		return r
	}, s)
}
