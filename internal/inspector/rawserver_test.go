package inspector

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// startRawServer serves raw JSON-RPC on an in-memory transport, answering
// each call with whatever respond returns - or, when respond reports
// ok=false, never answering it at all. It exists to simulate misbehaving
// servers (ones that hang, or paginate forever) that the SDK's own,
// well-behaved mcp.Server can't be made to imitate. It returns the
// client side of the transport.
func startRawServer(ctx context.Context, t *testing.T, respond func(req *jsonrpc.Request) (result any, ok bool)) mcp.Transport {
	t.Helper()

	clientTransport, serverTransport := mcp.NewInMemoryTransports()
	conn, err := serverTransport.Connect(ctx)
	if err != nil {
		t.Fatalf("serverTransport.Connect() error: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	go func() {
		for {
			msg, err := conn.Read(ctx)
			if err != nil {
				return
			}
			req, isReq := msg.(*jsonrpc.Request)
			if !isReq || !req.IsCall() {
				continue // notifications (e.g. notifications/initialized) need no answer
			}
			result, ok := respond(req)
			if !ok {
				continue
			}
			data, err := json.Marshal(result)
			if err != nil {
				return
			}
			if err := conn.Write(ctx, &jsonrpc.Response{ID: req.ID, Result: data}); err != nil {
				return
			}
		}
	}()
	return clientTransport
}
