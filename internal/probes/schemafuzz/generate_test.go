package schemafuzz

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"testing"

	"github.com/mbishflavien/mcp-xray/internal/probes/schemashape"
)

func kindCounts(t *testing.T, toolName string, schema string) map[string]int {
	t.Helper()
	mutations, errMsg := Generate(toolName, json.RawMessage(schema))
	if errMsg != "" {
		t.Fatalf("Generate() error: %s", errMsg)
	}
	counts := make(map[string]int)
	for _, m := range mutations {
		counts[m.Kind]++
	}
	return counts
}

// TestGenerateCapsAnAdversarialSchema confirms a schema with far more
// properties than any reasonable tool would declare doesn't blow up
// Generate's output. A malicious or buggy MCP server could otherwise use
// this to exhaust the scanner's own memory and the time a scan takes.
func TestGenerateCapsAnAdversarialSchema(t *testing.T) {
	const propertyCount = 10_000

	properties := make(map[string]map[string]string, propertyCount)
	required := make([]string, 0, propertyCount)
	for i := range propertyCount {
		name := fmt.Sprintf("field_%d", i)
		properties[name] = map[string]string{"type": "string"}
		required = append(required, name)
	}
	schema, err := json.Marshal(map[string]any{
		"type":       "object",
		"properties": properties,
		"required":   required,
	})
	if err != nil {
		t.Fatalf("marshal adversarial schema: %v", err)
	}

	mutations, errMsg := Generate("greet", schema)
	if errMsg != "" {
		t.Fatalf("Generate() error: %s", errMsg)
	}

	// Each capped field can drive at most len(stringMutationTable)
	// mutations, plus one missing_required entry, plus one
	// mass-assignment mutation overall - nowhere near
	// propertyCount * (len(stringMutationTable) + 1).
	maxExpected := schemashape.MaxFields*(len(stringMutationTable)+1) + 1
	if len(mutations) > maxExpected {
		t.Errorf("Generate() produced %d mutations from %d properties, want at most %d",
			len(mutations), propertyCount, maxExpected)
	}
	if len(mutations) == 0 {
		t.Error("Generate() produced no mutations at all, want some (just capped)")
	}
}

func TestGenerateMissingRequired(t *testing.T) {
	counts := kindCounts(t, "greet", `{
		"type": "object",
		"properties": {"name": {"type": "string"}, "age": {"type": "number"}},
		"required": ["name"]
	}`)
	if counts["missing_required"] != 1 {
		t.Errorf("missing_required count = %d, want 1", counts["missing_required"])
	}
}

func TestGenerateStringMutations(t *testing.T) {
	counts := kindCounts(t, "greet", `{
		"type": "object",
		"properties": {"name": {"type": "string"}}
	}`)
	if counts["oversized_string"] != 1 {
		t.Errorf("oversized_string count = %d, want 1", counts["oversized_string"])
	}
	if counts["path_traversal"] != 1 {
		t.Errorf("path_traversal count = %d, want 1", counts["path_traversal"])
	}
	for _, kind := range []string{
		"null_byte_injection", "sql_injection", "shell_injection", "template_injection",
	} {
		if counts[kind] != 1 {
			t.Errorf("%s count = %d, want 1", kind, counts[kind])
		}
	}
}

func TestGenerateNumberMutation(t *testing.T) {
	counts := kindCounts(t, "greet", `{
		"type": "object",
		"properties": {"age": {"type": "number"}}
	}`)
	if counts["type_confusion"] != 1 {
		t.Errorf("type_confusion count = %d, want 1", counts["type_confusion"])
	}
}

func TestGenerateBooleanMutation(t *testing.T) {
	mutations, _ := Generate("toggle", json.RawMessage(`{"type":"object","properties":{"enabled":{"type":"boolean"}}}`))
	for _, m := range mutations {
		if m.ID == "toggle/type-confusion/enabled" {
			if m.Args["enabled"] != "false" {
				t.Errorf("enabled = %#v, want the string \"false\"", m.Args["enabled"])
			}
			return
		}
	}
	t.Error("no type_confusion mutation for a boolean field")
}

func TestGenerateNumericBoundaries(t *testing.T) {
	for propType, want := range map[string]int{"number": 2, "integer": 3} {
		counts := kindCounts(t, "list", `{"type":"object","properties":{"limit":{"type":"`+propType+`"}}}`)
		if counts["numeric_boundary"] != want {
			t.Errorf("%s field: numeric_boundary count = %d, want %d", propType, counts["numeric_boundary"], want)
		}
	}

	mutations, _ := Generate("list", json.RawMessage(`{"type":"object","properties":{"limit":{"type":"integer"}}}`))
	for _, m := range mutations {
		if m.ID == "list/numeric-boundary/int64-overflow/limit" {
			// What matters is that the value a server receives can't fit
			// an int64. (Its exact digits don't survive the trip anyway:
			// the host decodes args into float64 across the WASI boundary.)
			data, _ := json.Marshal(m.Args["limit"])
			if _, err := strconv.ParseInt(string(data), 10, 64); !errors.Is(err, strconv.ErrRange) {
				t.Errorf("int64-overflow value %s parses as an int64, want an overflow", data)
			}
			return
		}
	}
	t.Error("no int64-overflow mutation")
}

func TestGenerateMassAssignment(t *testing.T) {
	counts := kindCounts(t, "greet", `{
		"type": "object",
		"properties": {"name": {"type": "string"}}
	}`)
	if counts["mass_assignment"] != 1 {
		t.Errorf("mass_assignment count = %d, want 1", counts["mass_assignment"])
	}
}

// TestGenerateIsDeterministic confirms the same schema always yields the
// same mutations in the same order, so two scans of an unchanged server
// report their findings identically.
func TestGenerateIsDeterministic(t *testing.T) {
	schema := json.RawMessage(`{"type":"object","properties":{"e":{"type":"integer"},"a":{"type":"string"},"c":{"type":"integer"},"b":{"type":"string"},"d":{"type":"number"}}}`)
	first, _ := Generate("t", schema)
	for range 20 {
		again, _ := Generate("t", schema)
		if len(again) != len(first) {
			t.Fatalf("got %d mutations, then %d", len(first), len(again))
		}
		for i := range first {
			if first[i].ID != again[i].ID {
				t.Fatalf("mutation %d: %s, then %s", i, first[i].ID, again[i].ID)
			}
		}
	}
}

// TestGenerateHandlesNullableFields confirms a schema using the
// ["type", "null"] array form still gets fuzzed - previously one nullable
// field failed the whole parse and the tool got no mutations at all.
func TestGenerateHandlesNullableFields(t *testing.T) {
	mutations, errMsg := Generate("search", json.RawMessage(`{"type":"object","properties":{"q":{"type":"string"},"limit":{"type":["integer","null"]}}}`))
	if errMsg != "" {
		t.Fatalf("Generate() error: %s", errMsg)
	}
	var sawLimit bool
	for _, m := range mutations {
		if m.ID == "search/type-confusion/limit" {
			sawLimit = true
		}
	}
	if !sawLimit {
		t.Error("no type-confusion mutation for the nullable integer field \"limit\"")
	}
}

func TestGenerateInvalidSchema(t *testing.T) {
	_, errMsg := Generate("greet", json.RawMessage(`not json`))
	if errMsg == "" {
		t.Error("Generate() with invalid schema should return an error message")
	}
}
