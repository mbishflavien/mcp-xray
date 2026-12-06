package inspector

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/mbishflavien/mcp-xray/internal/buildinfo"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type greetArgs struct {
	Name string `json:"name" jsonschema:"the person to greet"`
}

func startTestServer(ctx context.Context, t *testing.T) *Session {
	t.Helper()

	server := mcp.NewServer(&mcp.Implementation{Name: "test-server", Version: "1.2.3"}, nil)
	mcp.AddTool(server, &mcp.Tool{Name: "greet", Description: "say hi"},
		func(_ context.Context, _ *mcp.CallToolRequest, args greetArgs) (*mcp.CallToolResult, any, error) {
			return &mcp.CallToolResult{
				Content: []mcp.Content{&mcp.TextContent{Text: "Hi " + args.Name}},
			}, nil, nil
		})
	server.AddResource(&mcp.Resource{URI: "file:///readme.txt", Name: "readme"}, nil)
	server.AddPrompt(&mcp.Prompt{Name: "welcome"}, nil)

	clientTransport, serverTransport := mcp.NewInMemoryTransports()

	if _, err := server.Connect(ctx, serverTransport, nil); err != nil {
		t.Fatalf("server.Connect() error: %v", err)
	}

	session, err := Connect(ctx, clientTransport)
	if err != nil {
		t.Fatalf("Connect() error: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

// TestSnapshotCapsToolCount confirms Snapshot doesn't collect an
// unbounded number of tools from a server. The SDK's own pagination has
// no cap on page count, so a malicious or buggy server returning many
// more tools than any real one would is exactly the scenario maxListItems
// exists to bound.
func TestSnapshotCapsToolCount(t *testing.T) {
	old := maxListItems
	maxListItems = 3
	t.Cleanup(func() { maxListItems = old })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	server := mcp.NewServer(&mcp.Implementation{Name: "many-tools-server", Version: "1.0.0"}, nil)
	for i := range 10 {
		name := "tool_" + string(rune('a'+i))
		mcp.AddTool(server, &mcp.Tool{Name: name, Description: "a tool"},
			func(_ context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
				return &mcp.CallToolResult{}, nil, nil
			})
	}

	clientTransport, serverTransport := mcp.NewInMemoryTransports()
	if _, err := server.Connect(ctx, serverTransport, nil); err != nil {
		t.Fatalf("server.Connect() error: %v", err)
	}
	session, err := Connect(ctx, clientTransport)
	if err != nil {
		t.Fatalf("Connect() error: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })

	snap, err := session.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot() error: %v", err)
	}
	if len(snap.Tools) != 3 {
		t.Errorf("Snapshot() collected %d tools from a 10-tool server with maxListItems=3, want exactly 3", len(snap.Tools))
	}
}

// TestConnectBoundsAHungHandshake confirms a server that never answers
// initialize makes Connect fail after handshakeTimeout, rather than block
// forever under a ctx with no deadline of its own.
func TestConnectBoundsAHungHandshake(t *testing.T) {
	old := handshakeTimeout
	handshakeTimeout = 200 * time.Millisecond
	t.Cleanup(func() { handshakeTimeout = old })

	ctx := t.Context() // deliberately no deadline
	transport := startRawServer(ctx, t, func(*jsonrpc.Request) (any, bool) { return nil, false })

	done := make(chan error, 1)
	go func() {
		s, err := Connect(ctx, transport)
		if err == nil {
			_ = s.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("Connect() to a server that never answers initialize: want an error, got nil")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Connect() still blocked 10s after a 200ms handshakeTimeout")
	}
}

// TestConnectSessionOutlivesTheHandshakeDeadline confirms bounding the
// handshake doesn't also bound the session: calls made well after
// handshakeTimeout has passed still work.
func TestConnectSessionOutlivesTheHandshakeDeadline(t *testing.T) {
	old := handshakeTimeout
	handshakeTimeout = 100 * time.Millisecond
	t.Cleanup(func() { handshakeTimeout = old })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	session := startTestServer(ctx, t)

	time.Sleep(3 * handshakeTimeout)
	if _, err := session.CallTool(ctx, "greet", map[string]any{"name": "x"}); err != nil {
		t.Errorf("CallTool() after the handshake deadline passed: %v", err)
	}
}

// TestSnapshotBoundsAServerThatNeverAnswersList confirms a server that
// completes the handshake but then never answers tools/list makes
// Snapshot fail after snapshotTimeout instead of blocking forever.
func TestSnapshotBoundsAServerThatNeverAnswersList(t *testing.T) {
	old := snapshotTimeout
	snapshotTimeout = 200 * time.Millisecond
	t.Cleanup(func() { snapshotTimeout = old })

	ctx := t.Context() // deliberately no deadline
	transport := startRawServer(ctx, t, func(req *jsonrpc.Request) (any, bool) {
		if req.Method == "initialize" {
			return initializeResult(req), true
		}
		return nil, false
	})
	session, err := Connect(ctx, transport)
	if err != nil {
		t.Fatalf("Connect() error: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })

	done := make(chan error, 1)
	go func() {
		_, err := session.Snapshot(ctx)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("Snapshot() against a server that never answers tools/list: want an error, got nil")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Snapshot() still blocked 10s after a 200ms snapshotTimeout")
	}
}

// TestSnapshotCapsPageCount confirms a server returning empty pages with
// a fresh nextCursor forever is cut off after maxListPages requests -
// maxListItems never triggers there, since no items ever arrive.
func TestSnapshotCapsPageCount(t *testing.T) {
	old := maxListPages
	maxListPages = 5
	t.Cleanup(func() { maxListPages = old })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var toolPages atomic.Int64
	transport := startRawServer(ctx, t, func(req *jsonrpc.Request) (any, bool) {
		switch req.Method {
		case "initialize":
			return initializeResult(req), true
		case "tools/list":
			n := toolPages.Add(1)
			return map[string]any{"tools": []any{}, "nextCursor": fmt.Sprintf("page-%d", n)}, true
		case "resources/list":
			return map[string]any{"resources": []any{}}, true
		case "prompts/list":
			return map[string]any{"prompts": []any{}}, true
		}
		return nil, false
	})
	session, err := Connect(ctx, transport)
	if err != nil {
		t.Fatalf("Connect() error: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })

	if _, err := session.Snapshot(ctx); err != nil {
		t.Fatalf("Snapshot() error: %v", err)
	}
	if got := toolPages.Load(); got != 5 {
		t.Errorf("server saw %d tools/list requests, want exactly maxListPages = 5", got)
	}
}

func TestSnapshotTruncatesOversizedServerInfo(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	server := mcp.NewServer(&mcp.Implementation{
		Name:    strings.Repeat("n", 100_000),
		Version: strings.Repeat("é", 1_000), // multi-byte, to exercise the rune-boundary cut
	}, nil)
	clientTransport, serverTransport := mcp.NewInMemoryTransports()
	if _, err := server.Connect(ctx, serverTransport, nil); err != nil {
		t.Fatalf("server.Connect() error: %v", err)
	}
	session, err := Connect(ctx, clientTransport)
	if err != nil {
		t.Fatalf("Connect() error: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })

	snap, err := session.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot() error: %v", err)
	}
	for field, v := range map[string]string{"ServerName": snap.ServerName, "ServerVersion": snap.ServerVersion} {
		if len(v) > maxServerInfoLen+len("...(truncated)") {
			t.Errorf("%s is %d bytes, want at most maxServerInfoLen plus the marker", field, len(v))
		}
		if !utf8.ValidString(v) {
			t.Errorf("%s is not valid UTF-8 after truncation", field)
		}
	}
}

// TestConnectIdentifiesAsThisBuild confirms the clientInfo a scanned
// server sees carries mcp-xray's real version, the same one -version and
// SARIF report.
func TestConnectIdentifiesAsThisBuild(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	got := make(chan string, 1)
	transport := startRawServer(ctx, t, func(req *jsonrpc.Request) (any, bool) {
		if req.Method != "initialize" {
			return nil, false
		}
		var params struct {
			ClientInfo struct{ Name, Version string } `json:"clientInfo"`
		}
		_ = json.Unmarshal(req.Params, &params)
		got <- params.ClientInfo.Name + " " + params.ClientInfo.Version
		return initializeResult(req), true
	})
	session, err := Connect(ctx, transport)
	if err != nil {
		t.Fatalf("Connect() error: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })

	if info, want := <-got, "mcp-xray "+buildinfo.Version; info != want {
		t.Errorf("server saw clientInfo %q, want %q", info, want)
	}
}

func TestSnapshot(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	session := startTestServer(ctx, t)

	snap, err := session.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot() error: %v", err)
	}

	if snap.ServerName != "test-server" || snap.ServerVersion != "1.2.3" {
		t.Errorf("server info = %q %q, want %q %q", snap.ServerName, snap.ServerVersion, "test-server", "1.2.3")
	}
	if len(snap.Tools) != 1 || snap.Tools[0].Name != "greet" {
		t.Errorf("tools = %v, want one tool named greet", snap.Tools)
	}
	if len(snap.Resources) != 1 || snap.Resources[0].URI != "file:///readme.txt" {
		t.Errorf("resources = %v, want one resource file:///readme.txt", snap.Resources)
	}
	if len(snap.Prompts) != 1 || snap.Prompts[0].Name != "welcome" {
		t.Errorf("prompts = %v, want one prompt named welcome", snap.Prompts)
	}
}

func TestCallTool(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	session := startTestServer(ctx, t)

	result, err := session.CallTool(ctx, "greet", map[string]any{"name": "Flavien"})
	if err != nil {
		t.Fatalf("CallTool() error: %v", err)
	}
	if len(result.Content) != 1 {
		t.Fatalf("result.Content = %v, want one item", result.Content)
	}
	text, ok := result.Content[0].(*mcp.TextContent)
	if !ok || text.Text != "Hi Flavien" {
		t.Errorf("result.Content[0] = %v, want text %q", result.Content[0], "Hi Flavien")
	}
}

func TestCallToolUnknownTool(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	session := startTestServer(ctx, t)

	if _, err := session.CallTool(ctx, "does-not-exist", nil); err == nil {
		t.Error("CallTool() with an unknown tool name: want an error, got nil")
	}
}
