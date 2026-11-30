// Package probeproto defines the JSON wire types exchanged between the Go
// host and sandboxed WASI probes over stdin/stdout. Both sides import this
// package, so the "ABI" is ordinary typed Go code rather than a hand-rolled
// binary format.
package probeproto

import (
	"encoding/json"
	"io"
)

// MutationRequest is what the host sends a mutation-generating probe (for
// example schema-fuzz or auth-bypass) on stdin: the one tool's name and its
// input schema.
type MutationRequest struct {
	ToolName string          `json:"toolName"`
	Schema   json.RawMessage `json:"schema"`
}

// Mutation is one adversarial payload a probe wants the host to try against
// the real tool. If the call succeeds (or fails in the wrong way) when it
// shouldn't, that is evidence for a Finding.
type Mutation struct {
	ID          string         `json:"id"`
	Kind        string         `json:"kind"`
	Description string         `json:"description"`
	Args        map[string]any `json:"args"`
}

// MutationResponse is what a mutation-generating probe writes to stdout.
type MutationResponse struct {
	Mutations []Mutation `json:"mutations"`
	Error     string     `json:"error,omitempty"`
}

// RunMutationGenerator reads a MutationRequest from r, calls generate
// with its tool name and schema, and writes the resulting
// MutationResponse to w. Every WASI mutation-probe main (schemafuzz,
// authbypass, ratelimit) wraps exactly this - each is its own
// `package main` compiled to a separate .wasm binary, so they can't
// literally share one main(), but the read/unmarshal/call/marshal/write
// mechanics around generate were identical in all three and had no test
// coverage at all, since none of it was reachable from outside an
// untested package main. A malformed request or a generate that can't
// run is reported back as MutationResponse.Error, never a panic or a
// written-nothing exit - the host side (internal/probes.runMutationProbe)
// always gets valid JSON to parse.
func RunMutationGenerator(r io.Reader, w io.Writer, generate func(toolName string, schema json.RawMessage) ([]Mutation, string)) {
	in, err := io.ReadAll(r)
	if err != nil {
		writeMutationResponse(w, MutationResponse{Error: "read stdin: " + err.Error()})
		return
	}

	var input MutationRequest
	if err := json.Unmarshal(in, &input); err != nil {
		writeMutationResponse(w, MutationResponse{Error: "parse input: " + err.Error()})
		return
	}

	mutations, errMsg := generate(input.ToolName, input.Schema)
	writeMutationResponse(w, MutationResponse{Mutations: mutations, Error: errMsg})
}

func writeMutationResponse(w io.Writer, out MutationResponse) {
	_ = json.NewEncoder(w).Encode(out)
}
