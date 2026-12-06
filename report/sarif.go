package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/mbishflavien/mcp-xray/findings"
)

// SARIF (Static Analysis Results Interchange Format) is what GitHub code
// scanning and most CI systems in this space expect. mcp-xray's findings
// describe live tool-call behavior, not a source location, so there is no
// natural physicalLocation to report - we use logicalLocations (the tool
// name) instead of fabricating a fake file path. GitHub's UI renders
// these results without a source-line anchor, which is an accepted
// limitation of reporting on runtime behavior, not a bug to chase here.
type sarifWriter struct{}

// SARIF returns a Writer that renders a Result as a minimal SARIF 2.1.0
// log, suitable for `github/codeql-action/upload-sarif` or similar.
func SARIF() Writer { return sarifWriter{} }

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name    string      `json:"name"`
	Version string      `json:"version,omitempty"`
	Rules   []sarifRule `json:"rules"`
}

// sarifRule describes one kind of check, once, so each result can point
// at it by index instead of only by a bare ruleId string. GitHub code
// scanning reads its rule metadata from here; with no rules array it has
// nothing to show for a result's rule beyond the ID itself.
type sarifRule struct {
	ID               string              `json:"id"`
	ShortDescription sarifMessage        `json:"shortDescription"`
	Properties       sarifRuleProperties `json:"properties"`
}

// sarifRuleProperties carries the two property-bag entries GitHub code
// scanning acts on: "security" in tags marks the alerts as security
// alerts, and security-severity (a CVSS-style score, as a string) is what
// it ranks them by and labels Critical/High/Medium/Low.
type sarifRuleProperties struct {
	Tags             []string `json:"tags"`
	SecuritySeverity string   `json:"security-severity"`
}

// securitySeverityScore maps a Severity onto GitHub's security-severity
// bands (>= 9.0 critical, 7.0-8.9 high, 4.0-6.9 medium, 0.1-3.9 low),
// choosing a value inside each band. Info has no band of its own, so it
// gets the bottom of "low" rather than a 0.0 that would read as "none".
func securitySeverityScore(sev findings.Severity) string {
	switch sev {
	case findings.Critical:
		return "9.5"
	case findings.High:
		return "8.0"
	case findings.Medium:
		return "5.5"
	case findings.Low:
		return "3.0"
	default:
		return "0.1"
	}
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
}

// fingerprintKey names mcp-xray's fingerprint scheme in
// partialFingerprints; the version suffix lets the scheme change later
// without colliding with fingerprints computed the old way.
const fingerprintKey = "mcpXrayFinding/v1"

// sarifFingerprint identifies "the same issue" across scans: one rule
// against one tool. It deliberately excludes the message, evidence, and
// timing - those quote the server's output and vary from run to run, so
// including them would make every rescan look like a brand-new alert
// (and a fixed one look like it never existed).
func sarifFingerprint(ruleID, target string) string {
	sum := sha256.Sum256([]byte(ruleID + "\x00" + target))
	return hex.EncodeToString(sum[:16])
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations"`
}

type sarifLogicalLocation struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}

func sarifLevel(sev findings.Severity) string {
	switch sev {
	case findings.Critical, findings.High:
		return "error"
	case findings.Medium:
		return "warning"
	default: // Low, Info
		return "note"
	}
}

func sarifRuleID(f findings.Finding) string {
	if f.Kind != "" {
		return f.ProbeID + "/" + f.Kind
	}
	return f.ProbeID
}

// sarifRuleDescription is a rule's one-line description: which probe ran
// which check. Built only from the probe ID and Kind - both mcp-xray's
// own fixed strings - never from Title or Detail, which can quote the
// scanned server and vary per result.
func sarifRuleDescription(f findings.Finding) string {
	if f.Kind != "" {
		return fmt.Sprintf("%s probe: %s", f.ProbeID, strings.ReplaceAll(f.Kind, "_", " "))
	}
	return fmt.Sprintf("%s probe", f.ProbeID)
}

func (sarifWriter) Write(w io.Writer, r Result) error {
	results := make([]sarifResult, 0, len(r.Findings))
	rules := []sarifRule{}
	ruleIndex := map[string]int{}
	// A rule's severity is the worst any of its results reached: the
	// same check can produce, say, a medium internal error on one tool
	// and a high crash on another.
	var ruleSeverity []findings.Severity
	for _, f := range r.Findings {
		message := f.Title
		if f.Detail != "" {
			message += ": " + f.Detail
		}
		id := sarifRuleID(f)
		idx, ok := ruleIndex[id]
		if !ok {
			idx = len(rules)
			ruleIndex[id] = idx
			rules = append(rules, sarifRule{ID: id, ShortDescription: sarifMessage{Text: sarifRuleDescription(f)}})
			ruleSeverity = append(ruleSeverity, f.Severity)
		}
		ruleSeverity[idx] = max(ruleSeverity[idx], f.Severity)
		results = append(results, sarifResult{
			RuleID:    id,
			RuleIndex: idx,
			Level:     sarifLevel(f.Severity),
			Message:   sarifMessage{Text: message},
			Locations: []sarifLocation{{
				LogicalLocations: []sarifLogicalLocation{{Name: f.Target, Kind: "function"}},
			}},
			PartialFingerprints: map[string]string{fingerprintKey: sarifFingerprint(id, f.Target)},
		})
	}

	for i := range rules {
		rules[i].Properties = sarifRuleProperties{
			Tags:             []string{"security"},
			SecuritySeverity: securitySeverityScore(ruleSeverity[i]),
		}
	}

	log := sarifLog{
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool:    sarifTool{Driver: sarifDriver{Name: "mcp-xray", Version: r.ToolVersion, Rules: rules}},
			Results: results,
		}},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}
