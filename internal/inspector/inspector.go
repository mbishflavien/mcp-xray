// Package inspector connects to an MCP server over stdio and introspects
// everything it advertises: tools, resources, and prompts.
package inspector

import (
	"context"
	"fmt"
	"os/exec"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Session wraps a live connection to one MCP server.
type Session struct {
	session *mcp.ClientSession
}

// Connect opens a client session over the given transport. Tests use this
// directly with an in-memory transport; ConnectCommand is the real-world
// entry point.
//
// The initialize handshake is bounded by handshakeTimeout. Over HTTP,
// ConnectHTTP's ResponseHeaderTimeout already catches a server that
// never answers, but stdio has nothing equivalent: a server process that
// starts and then simply never writes a response would otherwise block
// mcp-xray forever, with no ctx deadline anywhere above it. Bounding the
// ctx passed to client.Connect only bounds the handshake - the SDK
// detaches the session's own lifetime from it.
func Connect(ctx context.Context, transport mcp.Transport) (*Session, error) {
	client := mcp.NewClient(&mcp.Implementation{Name: "mcp-xray", Version: "0.1.0"}, nil)

	hctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	session, err := client.Connect(hctx, transport, nil)
	if err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	return &Session{session: session}, nil
}

// handshakeTimeout bounds the MCP initialize handshake. Generous for a
// server that has to start up first (an interpreter, a container), short
// enough that a hung one doesn't stall a CI job indefinitely. A var so
// tests can shorten it.
var handshakeTimeout = 30 * time.Second

// ConnectCommand starts the given command and connects to it as an MCP
// server over stdio.
func ConnectCommand(ctx context.Context, command string, args ...string) (*Session, error) {
	s, err := Connect(ctx, &mcp.CommandTransport{Command: exec.Command(command, args...)})
	if err != nil {
		return nil, fmt.Errorf("connect to %s: %w", command, err)
	}
	return s, nil
}

// Close ends the connection, terminating the server process if it was
// started by ConnectCommand.
func (s *Session) Close() error {
	return s.session.Close()
}

// CallTool calls the named tool with the given arguments. It satisfies
// probe.ToolCaller structurally, so probes never need to import this
// package directly.
func (s *Session) CallTool(ctx context.Context, name string, args map[string]any) (*mcp.CallToolResult, error) {
	return s.session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
}

// maxListItems caps how many tools, resources, or prompts Snapshot will
// collect from a single server. The SDK's pagination has no built-in
// limit on page count: a malicious or buggy server could keep returning
// a nextCursor forever, growing these slices (and the scan that follows)
// without bound. 10,000 is far more than any real server advertises.
// A var, not a const, so tests can exercise the cap without needing to
// register 10,000 real tools.
var maxListItems = 10_000

// CapabilitySnapshot is everything a server advertised at connect time.
type CapabilitySnapshot struct {
	ServerName    string
	ServerVersion string
	Tools         []*mcp.Tool
	Resources     []*mcp.Resource
	Prompts       []*mcp.Prompt
}

// snapshotTimeout bounds the whole of Snapshot - every list request and
// every page of every one - for the same reason handshakeTimeout bounds
// Connect: over stdio, a server that answers initialize and then never
// answers tools/list would otherwise block forever. A var so tests can
// shorten it.
var snapshotTimeout = 60 * time.Second

// Snapshot introspects the connected server's tools, resources, and
// prompts, within snapshotTimeout.
func (s *Session) Snapshot(ctx context.Context) (*CapabilitySnapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, snapshotTimeout)
	defer cancel()

	snap := &CapabilitySnapshot{}

	if init := s.session.InitializeResult(); init != nil && init.ServerInfo != nil {
		snap.ServerName = init.ServerInfo.Name
		snap.ServerVersion = init.ServerInfo.Version
	}

	for tool, err := range s.session.Tools(ctx, nil) {
		if err != nil {
			return nil, fmt.Errorf("list tools: %w", err)
		}
		snap.Tools = append(snap.Tools, tool)
		if len(snap.Tools) >= maxListItems {
			break
		}
	}

	for resource, err := range s.session.Resources(ctx, nil) {
		if err != nil {
			return nil, fmt.Errorf("list resources: %w", err)
		}
		snap.Resources = append(snap.Resources, resource)
		if len(snap.Resources) >= maxListItems {
			break
		}
	}

	for prompt, err := range s.session.Prompts(ctx, nil) {
		if err != nil {
			return nil, fmt.Errorf("list prompts: %w", err)
		}
		snap.Prompts = append(snap.Prompts, prompt)
		if len(snap.Prompts) >= maxListItems {
			break
		}
	}

	return snap, nil
}
