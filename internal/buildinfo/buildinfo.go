// Package buildinfo holds facts about this build of mcp-xray itself that
// more than one package needs, so each has exactly one definition.
package buildinfo

// Version is mcp-xray's own version - not that of whatever server it's
// scanning. It's printed by -version, recorded in SARIF as
// driver.version, and sent to every scanned server as the MCP client's
// clientInfo.version during initialize, so all three always agree.
const Version = "0.1.0"
