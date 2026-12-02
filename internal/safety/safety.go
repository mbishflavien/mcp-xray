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

// KeywordPolicy blocks a tool when its name contains one of Keywords, or
// when the server itself annotates it destructiveHint: true, unless the
// tool is in Allowlist or AllowAll is set.
//
// The MCP spec warns clients never to make tool-use decisions from an
// untrusted server's annotations. That warning is about trusting a hint
// to *permit* something; here a hint can only ever add a block, never
// remove one, so a lying server gains nothing it couldn't already get
// (it can always just misbehave when called). An honest server, though,
// gets its own explicit "this is destructive" respected even when the
// tool's name gives no hint of it - cleanup_cache, rotate_keys,
// archive_project.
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
	// Only an explicit true counts. The spec's default for an absent
	// destructiveHint is also "true", but honoring that default would
	// block every unannotated tool - nearly all of them today - and
	// make the gate meaningless rather than safer.
	if a := tool.Annotations; a != nil && a.DestructiveHint != nil && *a.DestructiveHint {
		return false, "server annotates the tool destructiveHint: true"
	}
	name := strings.ToLower(tool.Name)
	for _, keyword := range p.Keywords {
		if strings.Contains(name, keyword) {
			return false, fmt.Sprintf("tool name contains %q", keyword)
		}
	}
	return true, ""
}
