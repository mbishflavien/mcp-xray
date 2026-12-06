// Package schemafuzz generates adversarial payloads from a tool's JSON
// Schema. The logic lives here as plain, natively-testable Go; cmd/probes/schemafuzz
// wraps it as a stdin/stdout program so it can also run sandboxed as WASI.
package schemafuzz

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/mbishflavien/mcp-xray/internal/probeproto"
	"github.com/mbishflavien/mcp-xray/internal/probes/schemashape"
)

const oversizedStringLen = 100_000

// Generate returns the mutations to try for the given tool and schema, or
// an error message (not a Go error, since this crosses the WASI boundary as
// plain JSON) if the schema can't be parsed.
func Generate(toolName string, schema json.RawMessage) ([]probeproto.Mutation, string) {
	var s schemashape.ObjectSchema
	if err := json.Unmarshal(schema, &s); err != nil {
		return nil, fmt.Sprintf("parse schema: %v", err)
	}
	s = schemashape.Cap(s)

	base := schemashape.BaseArgs(s)
	var mutations []probeproto.Mutation

	for _, name := range s.Required {
		args := schemashape.CloneArgs(base)
		delete(args, name)
		mutations = append(mutations, probeproto.Mutation{
			ID:          fmt.Sprintf("%s/missing-required/%s", toolName, name),
			Kind:        "missing_required",
			Description: fmt.Sprintf("omit required field %q", name),
			Args:        args,
		})
	}

	// Sorted, not map order: the same schema must always yield the same
	// mutations in the same order, or findings (and SARIF results) would
	// reshuffle between two scans of an unchanged server.
	for _, name := range schemashape.SortedNames(s) {
		switch prop := s.Properties[name]; prop.Type {
		case "string":
			mutations = append(mutations, stringMutations(toolName, name, base)...)
		case "number", "integer":
			args := schemashape.CloneArgs(base)
			args[name] = "not-a-number"
			mutations = append(mutations, probeproto.Mutation{
				ID:          fmt.Sprintf("%s/type-confusion/%s", toolName, name),
				Kind:        "type_confusion",
				Description: fmt.Sprintf("send a string where %q expects a number", name),
				Args:        args,
			})
			mutations = append(mutations, numericBoundaryMutations(toolName, name, string(prop.Type), base)...)
		case "boolean":
			// The string "false" is the interesting one: loosely typed
			// code that checks truthiness rather than type reads any
			// non-empty string - including "false" - as true, flipping
			// the flag to the opposite of what the caller asked for.
			args := schemashape.CloneArgs(base)
			args[name] = "false"
			mutations = append(mutations, probeproto.Mutation{
				ID:          fmt.Sprintf("%s/type-confusion/%s", toolName, name),
				Kind:        "type_confusion",
				Description: fmt.Sprintf("send the string \"false\" where %q expects a boolean", name),
				Args:        args,
			})
		}
	}

	if len(base) > 0 || len(s.Properties) > 0 {
		args := schemashape.CloneArgs(base)
		args["__mcp_xray_unexpected_field__"] = true
		mutations = append(mutations, probeproto.Mutation{
			ID:          fmt.Sprintf("%s/mass-assignment", toolName),
			Kind:        "mass_assignment",
			Description: "send an extra field the schema never declared",
			Args:        args,
		})
	}

	return mutations, ""
}

// numericBoundaryMutations returns the out-of-range values worth trying
// for a numeric property: a negative (quantities, counts, and limits are
// rarely meant to be one, and "-1" often means "everything"), 2^63 (one
// past int64's maximum, which a server parsing into a 64-bit integer
// overflows or rejects), and, for an integer field only, a fractional
// value that a lax parser silently truncates. Each is a schema-valid
// JSON number, so a server that doesn't range-check accepts it outright.
func numericBoundaryMutations(toolName, name, propType string, base map[string]any) []probeproto.Mutation {
	values := []struct {
		label       string
		value       any
		description string
	}{
		{"negative", -1, "send -1"},
		{"int64-overflow", float64(1 << 63), "send 2^63, one past the largest int64"},
	}
	if propType == "integer" {
		values = append(values, struct {
			label       string
			value       any
			description string
		}{"fractional", 1.5, "send 1.5 to an integer field"})
	}
	out := make([]probeproto.Mutation, 0, len(values))
	for _, v := range values {
		args := schemashape.CloneArgs(base)
		args[name] = v.value
		out = append(out, probeproto.Mutation{
			ID:          fmt.Sprintf("%s/numeric-boundary/%s/%s", toolName, v.label, name),
			Kind:        "numeric_boundary",
			Description: fmt.Sprintf("%s for %q", v.description, name),
			Args:        args,
		})
	}
	return out
}

// stringMutation is one (kind, value, description) triple to try for a
// string-typed property.
type stringMutation struct {
	kind, value, description string
}

var stringMutationTable = []stringMutation{
	{"oversized_string", strings.Repeat("A", oversizedStringLen), fmt.Sprintf("send a %d-character string", oversizedStringLen)},
	{"path_traversal", "../../../../../../etc/passwd", "send a path-traversal string"},
	{"null_byte_injection", "mcp-xray-probe\x00", "send a string with an embedded null byte"},
	{"sql_injection", "' OR '1'='1'; DROP TABLE users; --", "send a SQL-injection string"},
	{"shell_injection", "; rm -rf / #", "send a shell-injection string"},
	{"template_injection", "{{7*7}}${7*7}<%= 7*7 %>", "send a template-injection string"},
}

// stringMutations returns one mutation per entry in stringMutationTable for
// the given property, each varying only that property.
func stringMutations(toolName, name string, base map[string]any) []probeproto.Mutation {
	out := make([]probeproto.Mutation, 0, len(stringMutationTable))
	for _, sm := range stringMutationTable {
		args := schemashape.CloneArgs(base)
		args[name] = sm.value
		out = append(out, probeproto.Mutation{
			ID:          fmt.Sprintf("%s/%s/%s", toolName, strings.ReplaceAll(sm.kind, "_", "-"), name),
			Kind:        sm.kind,
			Description: fmt.Sprintf("%s for %q", sm.description, name),
			Args:        args,
		})
	}
	return out
}
