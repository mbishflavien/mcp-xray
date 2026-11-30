// Package safety implements the default probe.SafetyPolicy: a keyword
// gate that blocks calling a tool whose name suggests it's destructive,
// so a probe doesn't fuzz a tool literally named delete_all_records.
package safety

import (
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// DefaultKeywords are the tool-name substrings KeywordPolicy blocks by
// default, matched case-insensitively. Widening this list is strictly
// safer, never less safe: a tool blocked by mistake is still reachable
// via --allow-tool, but a genuinely destructive tool missed by every
// keyword here would be called with no gate at all.
var DefaultKeywords = []string{
	// Data destruction.
	"delete", "drop", "destroy", "remove", "purge",
	"truncate", "wipe", "erase", "format",
	// Process destruction - just as irreversible as data loss, but
	// naming the process being destroyed rather than data
	// (kill_session, terminate_instance, shutdown_server).
	"kill", "terminate", "shutdown",
	// Access/configuration destruction - revoking a credential, turning
	// a feature off, or resetting state are all one-way in the same
	// sense: whatever was there before is gone.
	"revoke", "disable", "reset",
}

// KeywordPolicy blocks a tool when its name contains one of Keywords,
// unless the tool is in Allowlist or AllowAll is set.
type KeywordPolicy struct {
	Keywords  []string
	Allowlist map[string]bool
	AllowAll  bool
}

// NewKeywordPolicy returns a KeywordPolicy using DefaultKeywords.
func NewKeywordPolicy() *KeywordPolicy {
	return &KeywordPolicy{Keywords: DefaultKeywords}
}

// Allow implements probe.SafetyPolicy.
func (p *KeywordPolicy) Allow(tool *mcp.Tool) (bool, string) {
	if p.AllowAll || p.Allowlist[tool.Name] {
		return true, ""
	}
	name := strings.ToLower(tool.Name)
	for _, keyword := range p.Keywords {
		if strings.Contains(name, keyword) {
			return false, fmt.Sprintf("tool name contains %q", keyword)
		}
	}
	return true, ""
}
