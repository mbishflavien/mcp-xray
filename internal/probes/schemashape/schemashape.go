// Package schemashape parses the flat-object subset of JSON Schema that
// mcp-xray's probes understand, and builds the placeholder argument sets
// they fill a tool's other fields with. schema-fuzz, auth-bypass, and
// rate-limit each need this exact logic; it lives here once instead of
// three times, so a fix (or a future improvement, like real $ref
// resolution) only has to happen in one place.
package schemashape

import (
	"encoding/json"
	"maps"
	"slices"
)

// ObjectSchema covers the subset of JSON Schema every probe understands: a
// flat object with typed properties and a required list. Nested schemas,
// $ref, oneOf/anyOf, and array item schemas are not resolved; properties
// using them are skipped rather than guessed at.
type ObjectSchema struct {
	Type       SchemaType              `json:"type"`
	Properties map[string]PropertySpec `json:"properties"`
	Required   []string                `json:"required"`
}

// PropertySpec is the one piece of a property's schema every probe here
// cares about: its declared JSON type.
type PropertySpec struct {
	Type SchemaType `json:"type"`
	// Enum and Default, when present, are what BaseArgs fills the field
	// with instead of a type-based placeholder - see BaseArgs.
	Enum    []any `json:"enum,omitempty"`
	Default any   `json:"default,omitempty"`
}

// SchemaType is a JSON Schema "type" keyword, which may be a single type
// name ("string") or an array of them (["string", "null"]). The array
// form is how JSON Schema spells a nullable field, and generators emit it
// routinely - pydantic does for every Optional[...] - so rejecting it
// would fail the whole schema's parse, leaving a tool with even one
// nullable field completely unprobed. An array resolves to its first
// non-"null" entry: the type a caller is expected to actually send. Any
// other shape (a number, an object) resolves to "", the same "unknown
// type, skip the field" treatment an unsupported type name gets.
type SchemaType string

func (t *SchemaType) UnmarshalJSON(data []byte) error {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*t = SchemaType(single)
		return nil
	}
	var many []string
	if err := json.Unmarshal(data, &many); err == nil {
		for _, name := range many {
			if name != "null" {
				*t = SchemaType(name)
				return nil
			}
		}
	}
	*t = ""
	return nil
}

// MaxFields caps how many required entries and how many properties a probe
// will consider. A malicious or buggy MCP server could otherwise advertise
// a tool with an enormous schema to inflate the scanner's own memory and
// the number of real calls a scan makes. 200 is far more than any
// reasonable tool declares.
const MaxFields = 200

// Cap trims s down to MaxFields required entries and MaxFields properties,
// so every downstream step (BaseArgs, a probe's own mutation loop) naturally
// respects the cap without each needing its own counter. The properties
// kept are the first MaxFields by name, so the same schema is always
// trimmed the same way - picking survivors by map iteration order would
// make which fields get tested (and so the whole report) vary run to run.
func Cap(s ObjectSchema) ObjectSchema {
	if len(s.Required) > MaxFields {
		s.Required = s.Required[:MaxFields]
	}
	if len(s.Properties) > MaxFields {
		trimmed := make(map[string]PropertySpec, MaxFields)
		for _, name := range SortedNames(s)[:MaxFields] {
			trimmed[name] = s.Properties[name]
		}
		s.Properties = trimmed
	}
	return s
}

// SortedNames returns s's property names in lexical order. Every probe
// that generates one mutation per property ranges over this instead of
// the Properties map directly: Go randomizes map iteration, so ranging
// over the map made the order of mutations - and therefore of findings
// in every report, and of results in SARIF that CI diffs between runs -
// change from one scan of the same server to the next.
func SortedNames(s ObjectSchema) []string {
	return slices.Sorted(maps.Keys(s.Properties))
}

// BaseArgs builds a minimal valid-looking argument set so a probe's own
// mutation only varies the field(s) it's actually testing.
//
// A field with an enum gets its first allowed value, and one with a
// default gets that default, before falling back to a placeholder for
// its type. The baseline has to actually be valid: if a "unit" field
// only accepts "celsius" or "fahrenheit", sending "mcp-xray-probe" there
// makes the server reject every mutation of every *other* field for that
// reason alone - each probe would then read a healthy-looking rejection
// while never really testing the field it targeted.
func BaseArgs(s ObjectSchema) map[string]any {
	args := make(map[string]any, len(s.Properties))
	for name, prop := range s.Properties {
		switch {
		case len(prop.Enum) > 0:
			args[name] = prop.Enum[0]
			continue
		case prop.Default != nil:
			args[name] = prop.Default
			continue
		}
		switch prop.Type {
		case "string":
			args[name] = "mcp-xray-probe"
		case "number", "integer":
			args[name] = 1
		case "boolean":
			args[name] = true
		}
	}
	return args
}

// CloneArgs returns an independent copy of src, so mutating the copy never
// affects the shared base args a probe generated it from.
func CloneArgs(src map[string]any) map[string]any {
	dst := make(map[string]any, len(src))
	maps.Copy(dst, src)
	return dst
}
