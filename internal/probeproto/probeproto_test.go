package probeproto

import (
	"bytes"
	"encoding/json"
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
