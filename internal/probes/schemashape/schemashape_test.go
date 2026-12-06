package schemashape

import (
	"encoding/json"
	"fmt"
	"testing"
)

func TestBaseArgsFillsEveryKnownType(t *testing.T) {
	args := BaseArgs(ObjectSchema{Properties: map[string]PropertySpec{
		"name":   {Type: "string"},
		"age":    {Type: "number"},
		"count":  {Type: "integer"},
		"active": {Type: "boolean"},
		"nested": {Type: "object"}, // unhandled type: skipped, not guessed at
	}})

	want := map[string]any{"name": "mcp-xray-probe", "age": 1, "count": 1, "active": true}
	if len(args) != len(want) {
		t.Fatalf("BaseArgs() = %v, want exactly %v", args, want)
	}
	for k, v := range want {
		if args[k] != v {
			t.Errorf("BaseArgs()[%q] = %v, want %v", k, args[k], v)
		}
	}
}

func TestSortedNamesIsLexical(t *testing.T) {
	got := SortedNames(ObjectSchema{Properties: map[string]PropertySpec{"b": {}, "c": {}, "a": {}}})
	if fmt.Sprint(got) != "[a b c]" {
		t.Errorf("SortedNames() = %v, want [a b c]", got)
	}
}

// TestCapKeepsTheSameFieldsEveryTime confirms an oversized schema is
// trimmed deterministically - to the first MaxFields names - rather than
// by whatever order map iteration happens to visit.
func TestCapKeepsTheSameFieldsEveryTime(t *testing.T) {
	props := make(map[string]PropertySpec, MaxFields+50)
	for i := range MaxFields + 50 {
		props[fmt.Sprintf("field_%04d", i)] = PropertySpec{Type: "string"}
	}
	for range 5 {
		capped := Cap(ObjectSchema{Properties: props})
		if _, ok := capped.Properties["field_0000"]; !ok {
			t.Fatal("Cap() dropped field_0000, the lexically first field")
		}
		if _, ok := capped.Properties[fmt.Sprintf("field_%04d", MaxFields)]; ok {
			t.Fatalf("Cap() kept field_%04d, past the first MaxFields names", MaxFields)
		}
	}
}

// TestSchemaTypeAcceptsNullableArrays confirms the array form of "type"
// parses instead of failing the whole schema, resolving to the first
// non-null type.
func TestSchemaTypeAcceptsNullableArrays(t *testing.T) {
	var s ObjectSchema
	raw := `{"type":"object","properties":{
		"a":{"type":"string"},
		"b":{"type":["integer","null"]},
		"c":{"type":["null","boolean"]},
		"d":{"type":["null"]},
		"e":{"type":7}
	}}`
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		t.Fatalf("Unmarshal() error: %v", err)
	}
	want := map[string]SchemaType{"a": "string", "b": "integer", "c": "boolean", "d": "", "e": ""}
	for name, w := range want {
		if got := s.Properties[name].Type; got != w {
			t.Errorf("property %q type = %q, want %q", name, got, w)
		}
	}
	if s.Type != "object" {
		t.Errorf("schema type = %q, want object", s.Type)
	}
}

// TestBaseArgsPrefersEnumAndDefault confirms a field constrained to an
// enum (or given a default) gets a value the server will actually accept,
// rather than a type-based placeholder it would reject.
func TestBaseArgsPrefersEnumAndDefault(t *testing.T) {
	var s ObjectSchema
	raw := `{"type":"object","properties":{
		"unit":{"type":"string","enum":["celsius","fahrenheit"]},
		"days":{"type":"integer","default":3},
		"both":{"type":"string","enum":["x"],"default":"y"},
		"plain":{"type":"string"}
	}}`
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		t.Fatalf("Unmarshal() error: %v", err)
	}
	args := BaseArgs(s)
	want := map[string]any{"unit": "celsius", "days": float64(3), "both": "x", "plain": "mcp-xray-probe"}
	for name, w := range want {
		if args[name] != w {
			t.Errorf("BaseArgs()[%q] = %#v, want %#v", name, args[name], w)
		}
	}
}

func TestCloneArgsIsIndependent(t *testing.T) {
	src := map[string]any{"name": "original"}
	clone := CloneArgs(src)
	clone["name"] = "changed"

	if src["name"] != "original" {
		t.Errorf("CloneArgs() mutation leaked back into src: %v", src)
	}
}

// TestCapTrimsAnAdversarialSchema confirms a schema with far more required
// entries and properties than any reasonable tool would declare gets capped
// at MaxFields of each, rather than letting a malicious or buggy MCP server
// inflate a probe's resource use via its advertised schema.
func TestCapTrimsAnAdversarialSchema(t *testing.T) {
	const propertyCount = 10_000

	properties := make(map[string]PropertySpec, propertyCount)
	required := make([]string, 0, propertyCount)
	for i := range propertyCount {
		name := fmt.Sprintf("field_%d", i)
		properties[name] = PropertySpec{Type: "string"}
		required = append(required, name)
	}

	capped := Cap(ObjectSchema{Properties: properties, Required: required})

	if len(capped.Properties) != MaxFields {
		t.Errorf("Cap() left %d properties, want exactly %d", len(capped.Properties), MaxFields)
	}
	if len(capped.Required) != MaxFields {
		t.Errorf("Cap() left %d required entries, want exactly %d", len(capped.Required), MaxFields)
	}
}

func TestCapLeavesASmallSchemaUntouched(t *testing.T) {
	s := ObjectSchema{
		Properties: map[string]PropertySpec{"name": {Type: "string"}},
		Required:   []string{"name"},
	}
	capped := Cap(s)
	if len(capped.Properties) != 1 || len(capped.Required) != 1 {
		t.Errorf("Cap() changed a schema well under MaxFields: %+v", capped)
	}
}
