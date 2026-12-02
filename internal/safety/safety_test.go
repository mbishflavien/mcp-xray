package safety

import (
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestKeywordPolicyAllow(t *testing.T) {
	cases := []struct {
		name     string
		toolName string
		want     bool
	}{
		{"plain lookup is allowed", "get_weather", true},
		{"delete is blocked", "delete_all_records", false},
		{"DROP is blocked case-insensitively", "DROP_TABLE", false},
		{"destroy is blocked", "destroy_instance", false},
		{"purge is blocked", "purge_cache", false},
		{"a word that merely contains the keyword is still blocked", "undelete_backup", false},
		{"kill is blocked", "kill_session", false},
		{"terminate is blocked", "terminate_instance", false},
		{"shutdown is blocked", "shutdown_server", false},
		{"revoke is blocked", "revoke_token", false},
		{"disable is blocked", "disable_feature", false},
		{"reset is blocked", "reset_password", false},
	}

	policy := NewKeywordPolicy()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ok, reason := policy.Allow(&mcp.Tool{Name: tc.toolName})
			if ok != tc.want {
				t.Errorf("Allow(%q) = (%v, %q), want ok = %v", tc.toolName, ok, reason, tc.want)
			}
			if !ok && reason == "" {
				t.Error("a blocked call should have a non-empty reason")
			}
		})
	}
}

func TestKeywordPolicyAllowlistOverride(t *testing.T) {
	policy := NewKeywordPolicy()
	policy.Allowlist = map[string]bool{"delete_draft": true}

	if ok, _ := policy.Allow(&mcp.Tool{Name: "delete_draft"}); !ok {
		t.Error("an allowlisted tool should be allowed despite the keyword match")
	}
	if ok, _ := policy.Allow(&mcp.Tool{Name: "delete_all_records"}); ok {
		t.Error("a non-allowlisted destructive tool should still be blocked")
	}
}

func TestKeywordPolicyHonorsDestructiveHint(t *testing.T) {
	yes, no := true, false
	policy := NewKeywordPolicy()

	if ok, reason := policy.Allow(&mcp.Tool{Name: "cleanup_cache", Annotations: &mcp.ToolAnnotations{DestructiveHint: &yes}}); ok {
		t.Error("a tool annotated destructiveHint: true should be blocked even with a benign-looking name")
	} else if reason == "" {
		t.Error("a blocked call should have a non-empty reason")
	}
	if ok, _ := policy.Allow(&mcp.Tool{Name: "cleanup_cache", Annotations: &mcp.ToolAnnotations{DestructiveHint: &no}}); !ok {
		t.Error("destructiveHint: false should not block a benign-looking name")
	}
	if ok, _ := policy.Allow(&mcp.Tool{Name: "cleanup_cache", Annotations: &mcp.ToolAnnotations{}}); !ok {
		t.Error("an absent destructiveHint should not block on its own")
	}
	if ok, _ := policy.Allow(&mcp.Tool{Name: "delete_all", Annotations: &mcp.ToolAnnotations{DestructiveHint: &no}}); ok {
		t.Error("destructiveHint: false must never un-block a keyword match")
	}

	policy.Allowlist = map[string]bool{"cleanup_cache": true}
	if ok, _ := policy.Allow(&mcp.Tool{Name: "cleanup_cache", Annotations: &mcp.ToolAnnotations{DestructiveHint: &yes}}); !ok {
		t.Error("--allow-tool should still override the annotation, like it overrides keywords")
	}
}

func TestKeywordPolicyAllowAll(t *testing.T) {
	policy := NewKeywordPolicy()
	policy.AllowAll = true

	if ok, _ := policy.Allow(&mcp.Tool{Name: "delete_all_records"}); !ok {
		t.Error("AllowAll should override every keyword match")
	}
}
