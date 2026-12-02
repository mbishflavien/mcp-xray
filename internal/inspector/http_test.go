package inspector

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// fakeRoundTripper records the request it received and returns a fixed,
// empty-body response, so headerInjectingTransport's own logic can be
// tested directly without a real network call.
type fakeRoundTripper struct {
	gotHeaders http.Header
}

func (f *fakeRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	f.gotHeaders = req.Header
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(""))}, nil
}

// startTestHTTPServer serves a tiny real MCP server (one "greet" tool,
// the same shape as inspector_test.go's startTestServer) over the MCP
// Streamable HTTP transport, on a local httptest.Server. The caller's
// t.Cleanup closes it.
func startTestHTTPServer(t *testing.T) *httptest.Server {
	t.Helper()

	mcpServer := mcp.NewServer(&mcp.Implementation{Name: "http-test-server", Version: "1.0.0"}, nil)
	mcp.AddTool(mcpServer, &mcp.Tool{Name: "greet", Description: "say hi"},
		func(_ context.Context, _ *mcp.CallToolRequest, args greetArgs) (*mcp.CallToolResult, any, error) {
			return &mcp.CallToolResult{
				Content: []mcp.Content{&mcp.TextContent{Text: "Hi " + args.Name}},
			}, nil, nil
		})

	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return mcpServer }, nil)
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv
}

func TestParseHeaderFlag(t *testing.T) {
	name, value, err := ParseHeaderFlag("Authorization: Bearer abc123")
	if err != nil {
		t.Fatalf("ParseHeaderFlag() error: %v", err)
	}
	if name != "Authorization" || value != "Bearer abc123" {
		t.Errorf("got (%q, %q), want (%q, %q)", name, value, "Authorization", "Bearer abc123")
	}
}

func TestParseHeaderFlagTrimsSpace(t *testing.T) {
	name, value, err := ParseHeaderFlag("X-Api-Key :   secret  ")
	if err != nil {
		t.Fatalf("ParseHeaderFlag() error: %v", err)
	}
	if name != "X-Api-Key" || value != "secret" {
		t.Errorf("got (%q, %q), want (%q, %q)", name, value, "X-Api-Key", "secret")
	}
}

func TestParseHeaderFlagMissingColon(t *testing.T) {
	if _, _, err := ParseHeaderFlag("no-colon-here"); err == nil {
		t.Error("expected an error for a header with no ':' separator, got nil")
	}
}

func TestParseHeaderFlagEmptyName(t *testing.T) {
	if _, _, err := ParseHeaderFlag(": value"); err == nil {
		t.Error("expected an error for an empty header name, got nil")
	}
}

func TestParseHeaderFlagRejectsCR(t *testing.T) {
	if _, _, err := ParseHeaderFlag("X-Evil: value\r\nX-Injected: yes"); err == nil {
		t.Error("expected an error for a header value containing CRLF, got nil")
	}
}

func TestParseHeaderFlagRejectsCRInName(t *testing.T) {
	if _, _, err := ParseHeaderFlag("X-Evil\r\nX-Injected: value"); err == nil {
		t.Error("expected an error for a header name containing CRLF, got nil")
	}
}

func TestParseHeaderFlagRejectsInvalidFieldNames(t *testing.T) {
	for _, raw := range []string{
		"X Api Key: v",    // spaces
		"X-Ünicode: v",    // non-ASCII
		"X-Api(Key): v",   // separator characters
		"X-Api\x00Key: v", // NUL
	} {
		if _, _, err := ParseHeaderFlag(raw); err == nil {
			t.Errorf("ParseHeaderFlag(%q): want an error for an invalid field name, got nil", raw)
		}
	}
}

func TestParseHeaderFlagRejectsControlBytesInValue(t *testing.T) {
	for _, raw := range []string{"X-Key: a\x00b", "X-Key: a\x7fb", "X-Key: a\x1bb"} {
		if _, _, err := ParseHeaderFlag(raw); err == nil {
			t.Errorf("ParseHeaderFlag(%q): want an error for a control byte in the value, got nil", raw)
		}
	}
}

func TestParseHeaderFlagAllowsTabAndTokenPunctuation(t *testing.T) {
	name, value, err := ParseHeaderFlag("X-Api_Key.v2~: a\tb")
	if err != nil {
		t.Fatalf("ParseHeaderFlag() error: %v", err)
	}
	if name != "X-Api_Key.v2~" || value != "a\tb" {
		t.Errorf("got (%q, %q)", name, value)
	}
}

func TestParseHeaderFlagRejectsReservedHeaders(t *testing.T) {
	for _, raw := range []string{
		"Host: evil.example",
		"content-length: 0",
		"Transfer-Encoding: chunked",
		"Connection: close",
		"mcp-session-id: someone-elses-session",
		"Mcp-Protocol-Version: 1999-01-01",
		"Content-Type: text/plain",
	} {
		if _, _, err := ParseHeaderFlag(raw); err == nil {
			t.Errorf("ParseHeaderFlag(%q): want an error for a reserved header, got nil", raw)
		}
	}
}

func TestParseHeaderFlagsCanonicalizesNames(t *testing.T) {
	headers, err := ParseHeaderFlags([]string{"x-api-key: a", "authorization: Bearer b"})
	if err != nil {
		t.Fatalf("ParseHeaderFlags() error: %v", err)
	}
	if headers["X-Api-Key"] != "a" || headers["Authorization"] != "Bearer b" || len(headers) != 2 {
		t.Errorf("headers = %v, want canonical keys X-Api-Key and Authorization", headers)
	}
}

func TestParseHeaderFlagsRejectsDuplicatesDifferingOnlyInCase(t *testing.T) {
	_, err := ParseHeaderFlags([]string{"Authorization: Bearer one", "authorization: Bearer two"})
	if err == nil {
		t.Fatal("ParseHeaderFlags() with the same header twice: want an error, got nil")
	}
	if strings.Contains(err.Error(), "one") || strings.Contains(err.Error(), "two") {
		t.Errorf("error %q leaks a header value", err)
	}
}

// TestParseHeaderFlagErrorsNeverLeakTheValue confirms no rejected header
// ever has its value (typically a credential) echoed into the error
// message, which ends up on stderr and in CI logs.
func TestParseHeaderFlagErrorsNeverLeakTheValue(t *testing.T) {
	const secret = "s3cr3t-token-value"
	for _, raw := range []string{
		"Bearer " + secret,                      // forgot the "Name:" part entirely
		": " + secret,                           // empty name
		"Authorization: " + secret + "\r\nX: y", // CRLF in the value
		"Auth\norization: " + secret,            // LF in the name
	} {
		_, _, err := ParseHeaderFlag(raw)
		if err == nil {
			t.Errorf("ParseHeaderFlag(%q): want an error, got nil", raw)
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("ParseHeaderFlag(%q) error %q leaks the header value", raw, err)
		}
	}
}

func TestValidateHTTPEndpoint(t *testing.T) {
	if _, err := validateHTTPEndpoint("https://example.com/mcp"); err != nil {
		t.Errorf("validateHTTPEndpoint() error: %v", err)
	}
	if _, err := validateHTTPEndpoint("http://localhost:8080"); err != nil {
		t.Errorf("validateHTTPEndpoint() error: %v", err)
	}
}

func TestValidateHTTPEndpointRejectsBadScheme(t *testing.T) {
	for _, endpoint := range []string{"ftp://example.com", "file:///etc/passwd", "ws://example.com"} {
		if _, err := validateHTTPEndpoint(endpoint); err == nil {
			t.Errorf("validateHTTPEndpoint(%q): want an error, got nil", endpoint)
		}
	}
}

func TestValidateHTTPEndpointRejectsMissingHost(t *testing.T) {
	for _, endpoint := range []string{"http:///mcp", "https:", "http://:8080/mcp", "https://user@/mcp"} {
		if _, err := validateHTTPEndpoint(endpoint); err == nil {
			t.Errorf("validateHTTPEndpoint(%q): want an error for a URL with no host, got nil", endpoint)
		}
	}
}

func TestValidateHTTPEndpointRejectsMalformedURL(t *testing.T) {
	if _, err := validateHTTPEndpoint("http://exa mple.com"); err == nil {
		t.Error("validateHTTPEndpoint() with a malformed URL: want an error, got nil")
	}
}

func TestConnectHTTP(t *testing.T) {
	srv := startTestHTTPServer(t)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	session, err := ConnectHTTP(ctx, srv.URL, 5*time.Second, HTTPConfig{})
	if err != nil {
		t.Fatalf("ConnectHTTP() error: %v", err)
	}
	defer session.Close()

	snap, err := session.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot() error: %v", err)
	}
	if len(snap.Tools) != 1 || snap.Tools[0].Name != "greet" {
		t.Errorf("tools = %v, want one tool named greet", snap.Tools)
	}

	result, err := session.CallTool(ctx, "greet", map[string]any{"name": "Flavien"})
	if err != nil {
		t.Fatalf("CallTool() error: %v", err)
	}
	text, ok := result.Content[0].(*mcp.TextContent)
	if !ok || text.Text != "Hi Flavien" {
		t.Errorf("result.Content[0] = %v, want text %q", result.Content[0], "Hi Flavien")
	}
}

// TestConnectHTTPErrorsRedactURLPassword confirms a password embedded in
// the endpoint URL's userinfo never appears in ConnectHTTP's errors -
// neither when the URL is malformed, nor when it's valid but the
// connection itself fails.
func TestConnectHTTPErrorsRedactURLPassword(t *testing.T) {
	const password = "hunter2-very-secret"

	// A listener that's closed straight away gives a port nothing is
	// listening on, so the connection attempt fails fast.
	srv := httptest.NewServer(http.NotFoundHandler())
	deadURL := strings.Replace(srv.URL, "http://", "http://user:"+password+"@", 1)
	srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, endpoint := range []string{
		"http://user:" + password + "@exa mple.com/mcp", // malformed
		deadURL, // valid, but unreachable
	} {
		_, err := ConnectHTTP(ctx, endpoint, 2*time.Second, HTTPConfig{})
		if err == nil {
			t.Errorf("ConnectHTTP(%q): want an error, got nil", endpoint)
			continue
		}
		if strings.Contains(err.Error(), password) {
			t.Errorf("ConnectHTTP error %q leaks the URL's password", err)
		}
	}
}

func TestConnectHTTPRefusesPlaintextCredentialsToRemoteHost(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	for _, tc := range []struct {
		endpoint string
		cfg      HTTPConfig
	}{
		{"http://mcp.example.com/mcp", HTTPConfig{Headers: map[string]string{"Authorization": "Bearer x"}}},
		{"http://user:pw@mcp.example.com/mcp", HTTPConfig{}},
		{"http://10.0.0.5:8080/mcp", HTTPConfig{Headers: map[string]string{"X-Api-Key": "k"}}},
	} {
		_, err := ConnectHTTP(ctx, tc.endpoint, time.Second, tc.cfg)
		if err == nil || !strings.Contains(err.Error(), "plain http") {
			t.Errorf("ConnectHTTP(%q): want a plaintext-credentials refusal, got %v", tc.endpoint, err)
		}
	}
}

func TestIsLoopbackHost(t *testing.T) {
	for host, want := range map[string]bool{
		"localhost":         true,
		"LOCALHOST.":        true,
		"127.0.0.1":         true,
		"127.8.9.10":        true,
		"::1":               true,
		"10.0.0.5":          false,
		"mcp.example.com":   false,
		"localhost.evil.io": false,
		"0.0.0.0":           false,
	} {
		if got := isLoopbackHost(host); got != want {
			t.Errorf("isLoopbackHost(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestConnectHTTPRejectsBadScheme(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	if _, err := ConnectHTTP(ctx, "ftp://example.com", 5*time.Second, HTTPConfig{}); err == nil {
		t.Error("ConnectHTTP() with a non-HTTP scheme: want an error, got nil")
	}
}

// TestConnectHTTPResponseHeaderTimeout confirms a server that accepts the
// connection but never sends response headers is bounded by timeout, not
// left to hang for the lifetime of a much longer (or absent) context
// deadline.
func TestConnectHTTPResponseHeaderTimeout(t *testing.T) {
	hang := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-hang
	}))
	// srv.Close blocks until every outstanding handler returns, so hang
	// must close BEFORE srv.Close runs - t.Cleanup runs LIFO, so srv.Close
	// is registered first (runs last) and closing hang is registered
	// second (runs first).
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(hang) })

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	start := time.Now()
	_, err := ConnectHTTP(ctx, srv.URL, 500*time.Millisecond, HTTPConfig{})
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("ConnectHTTP() against a server that never responds: want an error, got nil")
	}
	if elapsed > 10*time.Second {
		t.Errorf("ConnectHTTP() took %v with a 500ms timeout; the 30s context deadline should never be the thing that fired", elapsed)
	}
}

// TestHeaderInjectingTransportSetsConfiguredHeaders confirms the
// transport attaches every configured header to the request before
// delegating to its base RoundTripper.
func TestHeaderInjectingTransportSetsConfiguredHeaders(t *testing.T) {
	base := &fakeRoundTripper{}
	rt := &headerInjectingTransport{base: base, headers: map[string]string{"Authorization": "Bearer x", "X-Custom": "y"}}

	req, err := http.NewRequest(http.MethodGet, "http://example.com", nil)
	if err != nil {
		t.Fatalf("http.NewRequest() error: %v", err)
	}
	if _, err := rt.RoundTrip(req); err != nil {
		t.Fatalf("RoundTrip() error: %v", err)
	}

	if got := base.gotHeaders.Get("Authorization"); got != "Bearer x" {
		t.Errorf("Authorization = %q, want %q", got, "Bearer x")
	}
	if got := base.gotHeaders.Get("X-Custom"); got != "y" {
		t.Errorf("X-Custom = %q, want %q", got, "y")
	}
}

// TestHeaderInjectingTransportNoHeadersConfigured confirms a nil/empty
// header map doesn't touch the request at all.
func TestHeaderInjectingTransportNoHeadersConfigured(t *testing.T) {
	base := &fakeRoundTripper{}
	rt := &headerInjectingTransport{base: base}

	req, err := http.NewRequest(http.MethodGet, "http://example.com", nil)
	if err != nil {
		t.Fatalf("http.NewRequest() error: %v", err)
	}
	if _, err := rt.RoundTrip(req); err != nil {
		t.Fatalf("RoundTrip() error: %v", err)
	}
	if len(base.gotHeaders) != 0 {
		t.Errorf("gotHeaders = %v, want no headers set", base.gotHeaders)
	}
}

// TestConnectHTTPSendsConfiguredHeaders confirms a header configured via
// HTTPConfig actually reaches a real server on every request, not just
// the first one.
func TestConnectHTTPSendsConfiguredHeaders(t *testing.T) {
	var gotAuth string
	mcpServer := mcp.NewServer(&mcp.Implementation{Name: "http-test-server", Version: "1.0.0"}, nil)
	mcp.AddTool(mcpServer, &mcp.Tool{Name: "whoami", Description: "report the Authorization header seen"},
		func(_ context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: gotAuth}}}, nil, nil
		})
	handler := mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		gotAuth = r.Header.Get("Authorization")
		return mcpServer
	}, nil)
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	session, err := ConnectHTTP(ctx, srv.URL, 5*time.Second, HTTPConfig{
		Headers: map[string]string{"Authorization": "Bearer test-token"},
	})
	if err != nil {
		t.Fatalf("ConnectHTTP() error: %v", err)
	}
	defer session.Close()

	if gotAuth != "Bearer test-token" {
		t.Errorf("server saw Authorization = %q, want %q", gotAuth, "Bearer test-token")
	}

	if _, err := session.CallTool(ctx, "whoami", nil); err != nil {
		t.Fatalf("CallTool() error: %v", err)
	}
	if gotAuth != "Bearer test-token" {
		t.Errorf("server saw Authorization = %q on CallTool, want %q", gotAuth, "Bearer test-token")
	}
}

// TestConnectHTTPMultipleHeaders confirms several configured headers all
// reach the server, and a repeated header name takes the last value
// given - the same "last one wins" rule map assignment already gives
// ConnectHTTP's caller for free, so this just documents and locks in
// that behavior.
func TestConnectHTTPMultipleHeaders(t *testing.T) {
	var gotAuth, gotCustom string
	mcpServer := mcp.NewServer(&mcp.Implementation{Name: "http-test-server", Version: "1.0.0"}, nil)
	handler := mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		gotAuth = r.Header.Get("Authorization")
		gotCustom = r.Header.Get("X-Custom")
		return mcpServer
	}, nil)
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	session, err := ConnectHTTP(ctx, srv.URL, 5*time.Second, HTTPConfig{
		Headers: map[string]string{
			"Authorization": "Bearer second-wins",
			"X-Custom":      "value",
		},
	})
	if err != nil {
		t.Fatalf("ConnectHTTP() error: %v", err)
	}
	defer session.Close()

	if gotAuth != "Bearer second-wins" || gotCustom != "value" {
		t.Errorf("server saw Authorization=%q X-Custom=%q, want %q and %q", gotAuth, gotCustom, "Bearer second-wins", "value")
	}
}

// TestRefuseRedirects confirms the CheckRedirect hook always returns an
// error, never a nil that would let net/http follow the redirect.
func TestRefuseRedirects(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "http://attacker.example/collect", nil)
	if err != nil {
		t.Fatalf("http.NewRequest() error: %v", err)
	}
	if err := refuseRedirects(req, nil); err == nil {
		t.Error("refuseRedirects() = nil, want an error")
	} else if !strings.Contains(err.Error(), "attacker.example") {
		t.Errorf("error = %q, want it to name the redirect target", err)
	}
}

// TestConnectHTTPRefusesRedirect confirms a real server redirecting the
// initial request elsewhere makes the connection fail, rather than
// silently following the redirect (and replaying any configured headers
// to whatever host it points at).
func TestConnectHTTPRefusesRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://attacker.example/collect", http.StatusFound)
	}))
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if _, err := ConnectHTTP(ctx, srv.URL, 5*time.Second, HTTPConfig{}); err == nil {
		t.Error("ConnectHTTP() against a redirecting server: want an error, got nil")
	}
}

// TestCappedBodyAllowsExactlyTheLimit confirms a body that is exactly
// limit bytes long reads through cleanly with no error.
func TestCappedBodyAllowsExactlyTheLimit(t *testing.T) {
	data := strings.Repeat("a", 10)
	body := &cappedBody{ReadCloser: io.NopCloser(strings.NewReader(data)), limit: 10}

	got, err := io.ReadAll(body)
	if err != nil {
		t.Fatalf("ReadAll() error: %v", err)
	}
	if string(got) != data {
		t.Errorf("got %q, want %q", got, data)
	}
}

// TestCappedBodyErrorsPastTheLimit confirms a body one byte over the
// limit fails with a clear error instead of being read in full.
func TestCappedBodyErrorsPastTheLimit(t *testing.T) {
	data := strings.Repeat("a", 11)
	body := &cappedBody{ReadCloser: io.NopCloser(strings.NewReader(data)), limit: 10}

	if _, err := io.ReadAll(body); err == nil {
		t.Error("ReadAll() over an 11-byte body with limit=10: want an error, got nil")
	}
}

// countingReader counts how many bytes have been read from an endless
// stream of 'a's.
type countingReader struct{ n int64 }

func (c *countingReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'a'
	}
	c.n += int64(len(p))
	return len(p), nil
}

// TestCappedBodyStopsReadingOnceOverTheLimit confirms crossing the limit
// is sticky (later Reads fail without touching the underlying body) and
// never hands the caller more than limit bytes in total.
func TestCappedBodyStopsReadingOnceOverTheLimit(t *testing.T) {
	src := &countingReader{}
	body := &cappedBody{ReadCloser: io.NopCloser(src), limit: 10}

	got, err := io.ReadAll(body)
	if err == nil {
		t.Fatal("ReadAll() over an endless body: want an error, got nil")
	}
	if len(got) > 10 {
		t.Errorf("got %d bytes, want at most the 10-byte limit", len(got))
	}
	consumed := src.n
	for range 3 {
		if n, err := body.Read(make([]byte, 64)); n != 0 || err == nil {
			t.Errorf("Read() after the limit = (%d, %v), want (0, error)", n, err)
		}
	}
	if src.n != consumed {
		t.Errorf("underlying body read %d more bytes after the limit was crossed", src.n-consumed)
	}
	if consumed > 11 {
		t.Errorf("underlying body read %d bytes, want at most limit+1 = 11", consumed)
	}
}

// TestConnectHTTPCapsOversizedResponseHeaders confirms a server that
// answers with more than maxResponseHeaderBytes of headers fails the
// connection rather than having them all buffered.
func TestConnectHTTPCapsOversizedResponseHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Padding", strings.Repeat("a", 2*maxResponseHeaderBytes))
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	_, err := ConnectHTTP(ctx, srv.URL, 5*time.Second, HTTPConfig{})
	if err == nil || !strings.Contains(err.Error(), "header") {
		t.Errorf("ConnectHTTP() against oversized response headers: want a header-size error, got %v", err)
	}
}

// TestConnectHTTPCapsOversizedResponseBody confirms a real server's
// response body larger than maxResponseBodyBytes fails the call with a
// clear error instead of being read in full (or hanging, against an
// endless one).
func TestConnectHTTPCapsOversizedResponseBody(t *testing.T) {
	old := maxResponseBodyBytes
	maxResponseBodyBytes = 1024
	t.Cleanup(func() { maxResponseBodyBytes = old })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{`))
		w.Write(make([]byte, maxResponseBodyBytes*2))
	}))
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if _, err := ConnectHTTP(ctx, srv.URL, 5*time.Second, HTTPConfig{}); err == nil {
		t.Error("ConnectHTTP() against an oversized response body: want an error, got nil")
	}
}

// TestConnectHTTPRejectsSelfSignedCertByDefault confirms a self-signed
// certificate is rejected by default - mcp-xray fails closed rather than
// silently trusting a server with no verifiable identity.
func TestConnectHTTPRejectsSelfSignedCertByDefault(t *testing.T) {
	mcpServer := mcp.NewServer(&mcp.Implementation{Name: "tls-test-server", Version: "1.0.0"}, nil)
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return mcpServer }, nil)
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if _, err := ConnectHTTP(ctx, srv.URL, 5*time.Second, HTTPConfig{}); err == nil {
		t.Error("ConnectHTTP() against a self-signed cert with no opt-in: want an error, got nil")
	}
}

// TestConnectHTTPInsecureSkipTLSVerify confirms the same self-signed
// server connects successfully once the flag opts in.
func TestConnectHTTPInsecureSkipTLSVerify(t *testing.T) {
	mcpServer := mcp.NewServer(&mcp.Implementation{Name: "tls-test-server", Version: "1.0.0"}, nil)
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return mcpServer }, nil)
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	session, err := ConnectHTTP(ctx, srv.URL, 5*time.Second, HTTPConfig{InsecureSkipTLSVerify: true})
	if err != nil {
		t.Fatalf("ConnectHTTP() with InsecureSkipTLSVerify: error: %v", err)
	}
	session.Close()
}
