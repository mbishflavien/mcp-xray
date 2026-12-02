package report

import (
	"fmt"
	"io"
	"strings"
	"unicode"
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
	if _, err := fmt.Fprintf(w, "%d finding(s):\n\n", len(r.Findings)); err != nil {
		return err
	}
	for _, f := range r.Findings {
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
