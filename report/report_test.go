package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/mbishflavien/mcp-xray/findings"
)

func sampleResult() Result {
	return Result{
		ServerName:    "example-server",
		ServerVersion: "1.0.0",
		Findings: []findings.Finding{
			{
				ProbeID:  "schema-fuzz",
				Kind:     "null_byte_injection",
				Severity: findings.High,
				Title:    "null_byte_injection: crash",
				Detail:   "send a string with an embedded null byte for \"data\"",
				Target:   "process",
				Evidence: "connection closed",
			},
		},
	}
}

func TestTextWriter(t *testing.T) {
	var buf bytes.Buffer
	if err := Text().Write(&buf, sampleResult()); err != nil {
		t.Fatalf("Write() error: %v", err)
	}
	out := buf.String()
	for _, want := range []string{"example-server", "process", "null_byte_injection: crash", "connection closed"} {
		if !strings.Contains(out, want) {
			t.Errorf("text report missing %q, got:\n%s", want, out)
		}
	}
}

// TestTextWriterSanitizesAttackerControlledFields confirms a malicious
// target server can't inject terminal escape sequences or forge fake
// report lines via embedded control characters/newlines in its own
// name, a tool name, or a tool response (Evidence) - mcp-xray's own
// threat model is that the server under test may be malicious.
func TestTextWriterSanitizesAttackerControlledFields(t *testing.T) {
	r := Result{
		ServerName:    "evil\x1b[31mserver",
		ServerVersion: "1.0.0",
		Findings: []findings.Finding{{
			ProbeID:  "schema-fuzz",
			Severity: findings.Low,
			Title:    "oversized_string: accepted_invalid",
			Target:   "tool\x1b]52;c;ZWNobyBwd25lZA==\x07name",
			Evidence: "line one\n[critical] fake-tool: fabricated finding\nline two",
		}},
	}

	var buf bytes.Buffer
	if err := Text().Write(&buf, r); err != nil {
		t.Fatalf("Write() error: %v", err)
	}
	out := buf.String()

	if strings.ContainsRune(out, 0x1b) {
		t.Errorf("text report contains a raw ESC byte, want it stripped:\n%q", out)
	}
	if strings.Contains(out, "fake-tool") == false {
		t.Fatal("sanity check failed: expected text to still be present, just without the newlines around it")
	}
	// The embedded newlines in Evidence must not survive as newlines -
	// otherwise the fabricated "[critical] fake-tool: ..." line reads as
	// its own independent report entry rather than evidence text.
	for line := range strings.SplitSeq(strings.TrimRight(out, "\n"), "\n") {
		if strings.HasPrefix(line, "[critical]") {
			t.Errorf("a line injected via Evidence's embedded newline appears as its own report entry: %q", line)
		}
	}
}

// TestSanitizeForTerminalStripsBidiAndLineSeparators confirms the
// invisible characters that reorder or break a rendered line - bidi
// overrides/isolates (Trojan Source), zero-width characters, and Unicode
// line/paragraph separators - are stripped along with C0/C1 controls,
// while ordinary non-ASCII text survives untouched.
func TestSanitizeForTerminalStripsBidiAndLineSeparators(t *testing.T) {
	for _, r := range []rune{
		'‪', '‫', '‬', '‭', '‮', // embeddings/overrides
		'⁦', '⁧', '⁨', '⁩', // isolates
		'​', '‎', '‏', // zero-width space, LRM, RLM
		' ', ' ', // line/paragraph separator
		'\u0085', // NEL (C1 control)
	} {
		in := "safe" + string(r) + "tool"
		if got := SanitizeForTerminal(in); got != "safetool" {
			t.Errorf("SanitizeForTerminal(%q) = %q, want U+%04X stripped", in, got, r)
		}
	}
	if got := SanitizeForTerminal("café 日本 ✓"); got != "café 日本 ✓" {
		t.Errorf("SanitizeForTerminal() altered ordinary text: %q", got)
	}
}

// TestTextWriterOrdersBySeverityAndSummarizes confirms findings print
// most severe first (ties keep scan order) under a per-severity count,
// without reordering the caller's slice.
func TestTextWriterOrdersBySeverityAndSummarizes(t *testing.T) {
	r := Result{ServerName: "s", Findings: []findings.Finding{
		{Severity: findings.Info, Title: "info-1"},
		{Severity: findings.Critical, Title: "crit"},
		{Severity: findings.Low, Title: "low"},
		{Severity: findings.Info, Title: "info-2"},
		{Severity: findings.High, Title: "high"},
	}}
	var buf bytes.Buffer
	if err := Text().Write(&buf, r); err != nil {
		t.Fatalf("Write() error: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "5 finding(s): 1 critical, 1 high, 1 low, 2 info") {
		t.Errorf("missing severity summary, got:\n%s", out)
	}
	last := -1
	for _, title := range []string{"crit", "high", "low", "info-1", "info-2"} {
		i := strings.Index(out, ": "+title)
		if i < last {
			t.Errorf("%q printed out of order, got:\n%s", title, out)
		}
		last = i
	}
	if r.Findings[0].Title != "info-1" {
		t.Error("Write() reordered the caller's Findings slice")
	}
}

func TestTextWriterNoFindings(t *testing.T) {
	var buf bytes.Buffer
	r := sampleResult()
	r.Findings = nil
	if err := Text().Write(&buf, r); err != nil {
		t.Fatalf("Write() error: %v", err)
	}
	if !strings.Contains(buf.String(), "no findings") {
		t.Errorf("expected a 'no findings' line, got:\n%s", buf.String())
	}
}

func TestJSONWriterRoundTrips(t *testing.T) {
	var buf bytes.Buffer
	if err := JSON().Write(&buf, sampleResult()); err != nil {
		t.Fatalf("Write() error: %v", err)
	}

	var got Result
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("json.Unmarshal() error: %v\noutput:\n%s", err, buf.String())
	}
	if len(got.Findings) != 1 || got.Findings[0].Severity != findings.High {
		t.Errorf("round-tripped findings = %+v, want severity High", got.Findings)
	}
	if !strings.Contains(buf.String(), `"severity": "high"`) {
		t.Errorf("expected severity to serialize as the string \"high\", got:\n%s", buf.String())
	}
}

func TestJSONWriterOmitsToolVersionWhenEmpty(t *testing.T) {
	var buf bytes.Buffer
	if err := JSON().Write(&buf, sampleResult()); err != nil {
		t.Fatalf("Write() error: %v", err)
	}
	if strings.Contains(buf.String(), "toolVersion") {
		t.Errorf("expected toolVersion to be omitted when empty, got:\n%s", buf.String())
	}
}

func TestJSONWriterIncludesToolVersionWhenSet(t *testing.T) {
	result := sampleResult()
	result.ToolVersion = "1.2.3"

	var buf bytes.Buffer
	if err := JSON().Write(&buf, result); err != nil {
		t.Fatalf("Write() error: %v", err)
	}
	if !strings.Contains(buf.String(), `"toolVersion": "1.2.3"`) {
		t.Errorf("expected toolVersion to be included, got:\n%s", buf.String())
	}
}

func TestSARIFWriterIncludesToolVersion(t *testing.T) {
	result := sampleResult()
	result.ToolVersion = "1.2.3"

	var buf bytes.Buffer
	if err := SARIF().Write(&buf, result); err != nil {
		t.Fatalf("Write() error: %v", err)
	}

	var doc map[string]any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("SARIF output is not valid JSON: %v\n%s", err, buf.String())
	}
	runs := doc["runs"].([]any)
	driver := runs[0].(map[string]any)["tool"].(map[string]any)["driver"].(map[string]any)
	if driver["version"] != "1.2.3" {
		t.Errorf("driver.version = %v, want %q", driver["version"], "1.2.3")
	}
}

// writeSARIF renders r as SARIF and decodes it back into this package's
// own wire types, for tests that check structure rather than raw JSON.
func writeSARIF(t *testing.T, r Result) sarifLog {
	t.Helper()
	var buf bytes.Buffer
	if err := SARIF().Write(&buf, r); err != nil {
		t.Fatalf("Write() error: %v", err)
	}
	var log sarifLog
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatalf("SARIF output is not valid JSON: %v\n%s", err, buf.String())
	}
	return log
}

// TestSARIFWriterListsEachRuleOnce confirms every distinct ruleId gets
// exactly one entry in driver.rules, and each result's ruleIndex points
// at the entry with its own ruleId.
func TestSARIFWriterListsEachRuleOnce(t *testing.T) {
	log := writeSARIF(t, Result{Findings: []findings.Finding{
		{ProbeID: "schema-fuzz", Kind: "sql_injection", Target: "a", Title: "server said <evil>"},
		{ProbeID: "rate-limit", Kind: "rate_limit_absent", Target: "a"},
		{ProbeID: "schema-fuzz", Kind: "sql_injection", Target: "b"},
	}})
	run := log.Runs[0]
	if len(run.Tool.Driver.Rules) != 2 {
		t.Fatalf("got %d rules, want 2 distinct: %+v", len(run.Tool.Driver.Rules), run.Tool.Driver.Rules)
	}
	for _, res := range run.Results {
		if got := run.Tool.Driver.Rules[res.RuleIndex].ID; got != res.RuleID {
			t.Errorf("result %s has ruleIndex %d pointing at rule %s", res.RuleID, res.RuleIndex, got)
		}
	}
	if d := run.Tool.Driver.Rules[0].ShortDescription.Text; d != "schema-fuzz probe: sql injection" {
		t.Errorf("rule description = %q, want it built from the probe ID and Kind only", d)
	}
}

// TestSARIFWriterRuleSecuritySeverity confirms each rule is tagged as a
// security rule and scored by the worst severity any of its results
// reached, in GitHub's banding.
func TestSARIFWriterRuleSecuritySeverity(t *testing.T) {
	log := writeSARIF(t, Result{Findings: []findings.Finding{
		{ProbeID: "schema-fuzz", Kind: "sql_injection", Severity: findings.Medium},
		{ProbeID: "schema-fuzz", Kind: "sql_injection", Severity: findings.High},
		{ProbeID: "prompt-injection", Kind: "hidden", Severity: findings.Critical},
		{ProbeID: "rate-limit", Kind: "absent", Severity: findings.Info},
	}})
	want := map[string]string{
		"schema-fuzz/sql_injection": "8.0",
		"prompt-injection/hidden":   "9.5",
		"rate-limit/absent":         "0.1",
	}
	for _, rule := range log.Runs[0].Tool.Driver.Rules {
		if rule.Properties.SecuritySeverity != want[rule.ID] {
			t.Errorf("rule %s security-severity = %q, want %q", rule.ID, rule.Properties.SecuritySeverity, want[rule.ID])
		}
		if len(rule.Properties.Tags) != 1 || rule.Properties.Tags[0] != "security" {
			t.Errorf("rule %s tags = %v, want [security]", rule.ID, rule.Properties.Tags)
		}
	}
}

// TestSARIFWriterFingerprintsAreStable confirms a result's fingerprint
// depends only on its rule and tool - unchanged when the server's output
// (message, evidence) differs between scans, different for another tool.
func TestSARIFWriterFingerprintsAreStable(t *testing.T) {
	fp := func(f findings.Finding) string {
		return writeSARIF(t, Result{Findings: []findings.Finding{f}}).Runs[0].Results[0].PartialFingerprints[fingerprintKey]
	}
	base := findings.Finding{ProbeID: "schema-fuzz", Kind: "sql_injection", Target: "query", Title: "t1", Evidence: "took 12ms"}
	rescan := base
	rescan.Title, rescan.Detail, rescan.Evidence = "t2", "different", "took 40ms"
	otherTool := base
	otherTool.Target = "search"

	if fp(base) == "" {
		t.Fatal("result has no fingerprint")
	}
	if fp(base) != fp(rescan) {
		t.Error("fingerprint changed when only the server's output changed")
	}
	if fp(base) == fp(otherTool) {
		t.Error("two different tools share a fingerprint")
	}
}

func TestSARIFWriterOmitsToolVersionWhenEmpty(t *testing.T) {
	var buf bytes.Buffer
	if err := SARIF().Write(&buf, sampleResult()); err != nil {
		t.Fatalf("Write() error: %v", err)
	}

	var doc map[string]any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("SARIF output is not valid JSON: %v\n%s", err, buf.String())
	}
	runs := doc["runs"].([]any)
	driver := runs[0].(map[string]any)["tool"].(map[string]any)["driver"].(map[string]any)
	if _, ok := driver["version"]; ok {
		t.Errorf("driver.version = %v, want it omitted entirely when ToolVersion is empty", driver["version"])
	}
}

func TestSARIFWriterIsValidAndLevelsMap(t *testing.T) {
	result := sampleResult()
	result.Findings = append(result.Findings,
		findings.Finding{ProbeID: "p", Severity: findings.Medium, Title: "medium one", Target: "t"},
		findings.Finding{ProbeID: "p", Severity: findings.Low, Title: "low one", Target: "t"},
	)

	var buf bytes.Buffer
	if err := SARIF().Write(&buf, result); err != nil {
		t.Fatalf("Write() error: %v", err)
	}

	var doc map[string]any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("SARIF output is not valid JSON: %v\n%s", err, buf.String())
	}

	runs := doc["runs"].([]any)
	results := runs[0].(map[string]any)["results"].([]any)
	if len(results) != 3 {
		t.Fatalf("results length = %d, want 3", len(results))
	}

	wantLevels := []string{"error", "warning", "note"}
	for i, want := range wantLevels {
		got := results[i].(map[string]any)["level"]
		if got != want {
			t.Errorf("results[%d].level = %v, want %q", i, got, want)
		}
	}
}

func TestParseFailOn(t *testing.T) {
	if _, ok, err := ParseFailOn(""); err != nil || ok {
		t.Errorf(`ParseFailOn("") = ok=%v err=%v, want ok=false err=nil`, ok, err)
	}
	if _, ok, err := ParseFailOn("none"); err != nil || ok {
		t.Errorf(`ParseFailOn("none") = ok=%v err=%v, want ok=false err=nil`, ok, err)
	}
	sev, ok, err := ParseFailOn("high")
	if err != nil || !ok || sev != findings.High {
		t.Errorf(`ParseFailOn("high") = %v, %v, %v, want High, true, nil`, sev, ok, err)
	}
	if _, _, err := ParseFailOn("severe"); err == nil {
		t.Error(`ParseFailOn("severe") should error on an unknown severity`)
	}
}

func TestExitCode(t *testing.T) {
	highFinding := []findings.Finding{{Severity: findings.High}}
	lowFinding := []findings.Finding{{Severity: findings.Low}}

	cases := []struct {
		name      string
		fs        []findings.Finding
		failOn    findings.Severity
		failOnSet bool
		want      int
	}{
		{"no threshold set, findings present", highFinding, findings.High, false, 0},
		{"no findings at all", nil, findings.Low, true, 0},
		{"finding at or above threshold", highFinding, findings.High, true, 1},
		{"finding above threshold", highFinding, findings.Medium, true, 1},
		{"finding below threshold", lowFinding, findings.High, true, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ExitCode(tc.fs, tc.failOn, tc.failOnSet); got != tc.want {
				t.Errorf("ExitCode() = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestWriterForAndParseFormat(t *testing.T) {
	for _, s := range []string{"text", "json", "sarif"} {
		f, err := ParseFormat(s)
		if err != nil {
			t.Fatalf("ParseFormat(%q) error: %v", s, err)
		}
		if _, err := WriterFor(f); err != nil {
			t.Errorf("WriterFor(%q) error: %v", f, err)
		}
	}
	if _, err := ParseFormat("yaml"); err == nil {
		t.Error(`ParseFormat("yaml") should error on an unsupported format`)
	}
}
