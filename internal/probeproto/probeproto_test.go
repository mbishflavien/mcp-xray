package probeproto

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestRunMutationGeneratorHappyPath(t *testing.T) {
	var gotToolName string
	var gotSchema json.RawMessage
	generate := func(toolName string, schema json.RawMessage) ([]Mutation, string) {
		gotToolName, gotSchema = toolName, schema
		return []Mutation{{ID: "m1", Kind: "k", Description: "d", Args: map[string]any{"x": 1.0}}}, ""
	}

	req, err := json.Marshal(MutationRequest{ToolName: "greet", Schema: json.RawMessage(`{"type":"object"}`)})
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}

	var out bytes.Buffer
	RunMutationGenerator(bytes.NewReader(req), &out, generate)

	if gotToolName != "greet" {
		t.Errorf("generate saw toolName = %q, want %q", gotToolName, "greet")
	}
	if string(gotSchema) != `{"type":"object"}` {
		t.Errorf("generate saw schema = %s, want %s", gotSchema, `{"type":"object"}`)
	}

	var resp MutationResponse
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response: %v (raw: %s)", err, out.String())
	}
	if resp.Error != "" {
		t.Errorf("resp.Error = %q, want empty", resp.Error)
	}
	if len(resp.Mutations) != 1 || resp.Mutations[0].ID != "m1" {
		t.Errorf("resp.Mutations = %v, want one mutation with ID %q", resp.Mutations, "m1")
	}
}

func TestRunMutationGeneratorMalformedInput(t *testing.T) {
	called := false
	generate := func(string, json.RawMessage) ([]Mutation, string) {
		called = true
		return nil, ""
	}

	var out bytes.Buffer
	RunMutationGenerator(strings.NewReader("not json"), &out, generate)

	if called {
		t.Error("generate was called despite malformed input - it should never run on a request that didn't parse")
	}

	var resp MutationResponse
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response: %v (raw: %s)", err, out.String())
	}
	if resp.Error == "" {
		t.Error("resp.Error is empty, want an error describing the malformed input")
	}
	if !strings.Contains(resp.Error, "parse input") {
		t.Errorf("resp.Error = %q, want it to mention parsing the input", resp.Error)
	}
}

// failingReader always returns an error, simulating a broken stdin.
type failingReader struct{}

func (failingReader) Read([]byte) (int, error) {
	return 0, bytes.ErrTooLarge
}

func TestRunMutationGeneratorReadError(t *testing.T) {
	called := false
	generate := func(string, json.RawMessage) ([]Mutation, string) {
		called = true
		return nil, ""
	}

	var out bytes.Buffer
	RunMutationGenerator(failingReader{}, &out, generate)

	if called {
		t.Error("generate was called despite a failed stdin read")
	}

	var resp MutationResponse
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response: %v (raw: %s)", err, out.String())
	}
	if !strings.Contains(resp.Error, "read stdin") {
		t.Errorf("resp.Error = %q, want it to mention the stdin read failure", resp.Error)
	}
}

func TestRunMutationGeneratorPropagatesGenerateError(t *testing.T) {
	generate := func(string, json.RawMessage) ([]Mutation, string) {
		return nil, "schema has too many fields"
	}

	req, err := json.Marshal(MutationRequest{ToolName: "t", Schema: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}

	var out bytes.Buffer
	RunMutationGenerator(bytes.NewReader(req), &out, generate)

	var resp MutationResponse
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response: %v (raw: %s)", err, out.String())
	}
	if resp.Error != "schema has too many fields" {
		t.Errorf("resp.Error = %q, want %q", resp.Error, "schema has too many fields")
	}
	if len(resp.Mutations) != 0 {
		t.Errorf("resp.Mutations = %v, want none alongside an error", resp.Mutations)
	}
}
