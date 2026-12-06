// Package inspector connects to an MCP server over stdio and introspects
// everything it advertises: tools, resources, and prompts.
package inspector

import (
	"context"
	"fmt"
	"os/exec"
	"time"
	"unicode/utf8"

	"github.com/mbishflavien/mcp-xray/internal/buildinfo"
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
	client := mcp.NewClient(&mcp.Implementation{Name: "mcp-xray", Version: buildinfo.Version}, nil)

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
		snap.ServerName = truncateServerInfo(init.ServerInfo.Name)
		snap.ServerVersion = truncateServerInfo(init.ServerInfo.Version)
	}

	var err error
	snap.Tools, err = collectPages(ctx, "tools", func(ctx context.Context, cursor string) ([]*mcp.Tool, string, error) {
		res, err := s.session.ListTools(ctx, &mcp.ListToolsParams{Cursor: cursor})
		if err != nil {
			return nil, "", err
		}
		return res.Tools, res.NextCursor, nil
	})
	if err != nil {
		return nil, err
	}

	snap.Resources, err = collectPages(ctx, "resources", func(ctx context.Context, cursor string) ([]*mcp.Resource, string, error) {
		res, err := s.session.ListResources(ctx, &mcp.ListResourcesParams{Cursor: cursor})
		if err != nil {
			return nil, "", err
		}
		return res.Resources, res.NextCursor, nil
	})
	if err != nil {
		return nil, err
	}

	snap.Prompts, err = collectPages(ctx, "prompts", func(ctx context.Context, cursor string) ([]*mcp.Prompt, string, error) {
		res, err := s.session.ListPrompts(ctx, &mcp.ListPromptsParams{Cursor: cursor})
		if err != nil {
			return nil, "", err
		}
		return res.Prompts, res.NextCursor, nil
	})
	if err != nil {
		return nil, err
	}

	return snap, nil
}

// maxServerInfoLen caps the server's self-reported name and version.
// Both are purely descriptive, yet they head every text report, every
// SARIF/JSON result, and every single redraw of the live dashboard - an
// unbounded string there is a free way for a server to bloat every
// report or flood the operator's terminal. Real names and versions are
// a few dozen bytes at most.
const maxServerInfoLen = 256

// truncateServerInfo cuts s to at most maxServerInfoLen bytes, backing
// off to a UTF-8 rune boundary so the result is never invalid UTF-8.
func truncateServerInfo(s string) string {
	if len(s) <= maxServerInfoLen {
		return s
	}
	cut := maxServerInfoLen
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "...(truncated)"
}

// maxListPages caps how many pages collectPages will request for any one
// list. maxListItems alone doesn't bound pagination: a server answering
// every page with zero items and a fresh nextCursor never grows the
// result, so the SDK's own iterators (which have no page limit) would
// keep requesting pages until snapshotTimeout - a whole minute of
// pointless round trips. A var so tests can shorten it.
var maxListPages = 1_000

// collectPages pages through one list method, stopping at the first of:
// an empty nextCursor, maxListItems items, or maxListPages pages. Like
// the item cap, hitting the page cap is not an error: whatever was
// collected so far is still worth scanning.
func collectPages[T any](ctx context.Context, what string, list func(ctx context.Context, cursor string) (items []*T, next string, err error)) ([]*T, error) {
	var out []*T
	cursor := ""
	for range maxListPages {
		items, next, err := list(ctx, cursor)
		if err != nil {
			return nil, fmt.Errorf("list %s: %w", what, err)
		}
		for _, item := range items {
			out = append(out, item)
			if len(out) >= maxListItems {
				return out, nil
			}
		}
		if next == "" {
			return out, nil
		}
		cursor = next
	}
	return out, nil
}
