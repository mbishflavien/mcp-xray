package inspector

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// HTTPConfig configures ConnectHTTP's connection to a remote MCP server.
type HTTPConfig struct {
	// Headers are sent with every request to the server (for example,
	// Authorization). Keys and values must not contain CR or LF bytes;
	// build this map from repeated "Name: value" flags with
	// ParseHeaderFlag.
	Headers map[string]string

	// InsecureSkipTLSVerify disables TLS certificate verification.
	// Default false; only ever meant for a server under the operator's
	// own control using a self-signed certificate.
	InsecureSkipTLSVerify bool
}

// ParseHeaderFlag parses a "Name: value" string into a header name and
// value, rejecting shapes that could not possibly be a valid HTTP header
// field before any connection is attempted.
//
// Its errors never quote raw or the value: a -header flag is how a bearer
// token or API key reaches mcp-xray, and an error message ends up on
// stderr - and from there in CI logs, which are often far more widely
// readable than the secret itself should be. Only the header's name is
// ever echoed back, and only once it's been safely split off.
func ParseHeaderFlag(raw string) (name, value string, err error) {
	rawName, rawValue, ok := strings.Cut(raw, ":")
	if !ok {
		return "", "", fmt.Errorf(`header: missing ':' separator (want "Name: value")`)
	}
	name = strings.TrimSpace(rawName)
	value = strings.TrimSpace(rawValue)
	if name == "" {
		return "", "", fmt.Errorf("header: empty name")
	}
	if !isHTTPToken(name) {
		return "", "", fmt.Errorf("header: name is not a valid HTTP field name (letters, digits, and !#$%%&'*+-.^_`|~ only)")
	}
	if reservedHeaders[http.CanonicalHeaderKey(name)] {
		return "", "", fmt.Errorf("header %q: set by mcp-xray's HTTP transport itself and can't be overridden", name)
	}
	if i := strings.IndexFunc(value, isForbiddenFieldValueRune); i >= 0 {
		return "", "", fmt.Errorf("header %q: value contains a control byte (0x%02x)", name, value[i])
	}
	return name, value, nil
}

// ParseHeaderFlags parses every repeated -header flag with
// ParseHeaderFlag and builds HTTPConfig.Headers from them, keyed by
// canonical header name. Giving the same header twice is an error, even
// when the two differ only in case ("authorization" vs "Authorization"):
// both would otherwise survive as distinct map keys, and
// headerInjectingTransport's ranging over the map would then send
// whichever one Go's randomized map iteration happened to visit last -
// a different credential on different runs, with no warning.
func ParseHeaderFlags(raws []string) (map[string]string, error) {
	headers := make(map[string]string, len(raws))
	for _, raw := range raws {
		name, value, err := ParseHeaderFlag(raw)
		if err != nil {
			return nil, err
		}
		canonical := http.CanonicalHeaderKey(name)
		if _, dup := headers[canonical]; dup {
			return nil, fmt.Errorf("header %q given more than once", canonical)
		}
		headers[canonical] = value
	}
	return headers, nil
}

// reservedHeaders are header fields headerInjectingTransport must never
// overwrite, keyed by canonical form. The first group controls message
// framing and connection handling: letting a flag override them could
// desynchronize the request from its body (request smuggling against
// whatever proxy sits in front of the target) or redirect it to a
// different virtual host than the URL names. The second group is the
// MCP Streamable HTTP transport's own protocol state - Mcp-Session-Id in
// particular would let one scan silently ride (or hijack) another
// client's session instead of the fresh one mcp-xray negotiated.
var reservedHeaders = map[string]bool{
	"Host":              true,
	"Content-Length":    true,
	"Transfer-Encoding": true,
	"Connection":        true,
	"Keep-Alive":        true,
	"Proxy-Connection":  true,
	"Upgrade":           true,
	"Te":                true,
	"Trailer":           true,

	"Content-Type":         true,
	"Accept":               true,
	"Mcp-Session-Id":       true,
	"Mcp-Protocol-Version": true,
	"Last-Event-Id":        true,
}

// isHTTPToken reports whether s is a non-empty RFC 9110 "token" - the
// only shape a field name may take. Anything else (spaces, CR/LF, a
// second ':', non-ASCII) is either rejected by net/http at send time with
// a far less clear error, or worse, smuggled into the request in a shape
// some intermediary interprets differently than the server does.
func isHTTPToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

// isForbiddenFieldValueRune reports whether r may not appear in a header
// field value: every ASCII control character except horizontal tab. CR
// and LF are the classic header-injection pair, but NUL and the rest are
// just as invalid on the wire and have historically been truncation
// points in proxies and servers written in C.
func isForbiddenFieldValueRune(r rune) bool {
	return (r < 0x20 && r != '\t') || r == 0x7f
}

// validateHTTPEndpoint checks that endpoint parses as a URL with an http
// or https scheme, before anything tries to connect to it.
func validateHTTPEndpoint(endpoint string) (*url.URL, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		// *url.Error's message quotes the whole input, password and all;
		// report only the underlying reason.
		if uerr, ok := errors.AsType[*url.Error](err); ok {
			return nil, fmt.Errorf("invalid URL: %w", uerr.Err)
		}
		return nil, fmt.Errorf("invalid URL")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("unsupported scheme %q (must be http or https)", parsed.Scheme)
	}
	// "http:///mcp" or "https:" parse fine but name no host at all, and
	// what net/http then does with an empty host depends on proxy and
	// environment configuration rather than anything the operator meant -
	// refuse instead of guessing where a scan with credentials attached
	// would end up going.
	if parsed.Hostname() == "" {
		return nil, fmt.Errorf("URL has no host")
	}
	return parsed, nil
}

// ConnectHTTP connects to an MCP server reachable over HTTP, using the
// MCP Streamable HTTP transport. timeout bounds dialing, the TLS
// handshake, and waiting for response headers on every request the
// resulting session makes - deliberately explicit rather than left to
// net/http's unbounded defaults, since a malicious or compromised target
// could otherwise hang any of those stages indefinitely. It does not
// bound how long a call's body takes to finish sending or being read;
// callers already bound that themselves via ctx, exactly as
// ConnectCommand's callers do today.
func ConnectHTTP(ctx context.Context, endpoint string, timeout time.Duration, cfg HTTPConfig) (*Session, error) {
	parsed, err := validateHTTPEndpoint(endpoint)
	if err != nil {
		return nil, fmt.Errorf("connect to HTTP endpoint: %w", err)
	}
	// Every error from here on names the endpoint, so name it with any
	// userinfo password masked: "https://user:token@host/mcp" is a
	// perfectly valid way to hand mcp-xray a credential, and none of
	// these errors should be what leaks it into a CI log.
	display := parsed.Redacted()

	if parsed.Scheme == "http" && (len(cfg.Headers) > 0 || parsed.User != nil) && !isLoopbackHost(parsed.Hostname()) {
		return nil, fmt.Errorf("connect to %s: refusing to send credentials (-header or URL userinfo) over plain http to a non-loopback host; use https, or reach the server through a local tunnel", display)
	}

	dialer := &net.Dialer{Timeout: timeout}
	client := &http.Client{
		Transport: &headerInjectingTransport{
			base: &http.Transport{
				DialContext:           dialer.DialContext,
				TLSHandshakeTimeout:   timeout,
				ResponseHeaderTimeout: timeout,
				// cappedBody bounds the body; this bounds the headers,
				// which it never sees. net/http's client default is 10MiB
				// of headers per response - far more than any honest MCP
				// server sends, and memory a hostile one gets for free on
				// every single call.
				MaxResponseHeaderBytes: maxResponseHeaderBytes,
				TLSClientConfig:        &tls.Config{InsecureSkipVerify: cfg.InsecureSkipTLSVerify},
			},
			headers: cfg.Headers,
		},
		CheckRedirect: refuseRedirects,
	}

	// mcp-xray never acts on a server-initiated message mid-scan - it
	// takes one Snapshot up front, then only ever makes its own CallTool
	// requests - so the standalone SSE stream's only effect here would be
	// to hold one more long-lived connection open against a server that
	// might be malicious. Disabling it removes that attack surface
	// entirely rather than just bounding it.
	transport := &mcp.StreamableClientTransport{Endpoint: endpoint, HTTPClient: client, DisableStandaloneSSE: true}

	s, err := Connect(ctx, transport)
	if err != nil {
		return nil, fmt.Errorf("connect to %s: %w", display, err)
	}
	return s, nil
}

// isLoopbackHost reports whether host (a URL's Hostname(), so with no
// port or IPv6 brackets) names this machine's loopback interface.
// Plain http is fine there - nothing leaves the host - which is exactly
// the local-development case (and every test in this package) that
// ConnectHTTP's plaintext-credentials check must keep working, while any
// other host would see an Authorization header cross the network in the
// clear, readable by anything on the path. Only the literal name
// "localhost" is trusted by name; anything else must be a loopback IP
// literal, since an arbitrary hostname can resolve anywhere.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// refuseRedirects always refuses to follow a redirect. The server being
// scanned could otherwise redirect a request elsewhere - possibly to a
// host that shouldn't receive whatever headers headerInjectingTransport
// attaches to every request (a bearer token, say) - so mcp-xray never
// follows one silently: it fails the connection with a clear error
// instead.
func refuseRedirects(req *http.Request, _ []*http.Request) error {
	return fmt.Errorf("refusing to follow redirect to %s", req.URL)
}

// headerInjectingTransport wraps a base http.RoundTripper to attach
// configured headers (for example, Authorization) to every outgoing
// request. A server being scanned never sees a header it wasn't given.
type headerInjectingTransport struct {
	base    http.RoundTripper
	headers map[string]string
}

func (t *headerInjectingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if len(t.headers) > 0 {
		req = req.Clone(req.Context())
		for name, value := range t.headers {
			req.Header.Set(name, value)
		}
	}
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	resp.Body = &cappedBody{ReadCloser: resp.Body, limit: maxResponseBodyBytes}
	return resp, nil
}

// maxResponseBodyBytes bounds how much of a single HTTP response body
// ConnectHTTP's transport will ever read. Unlike maxScanLen (which caps a
// prompt-injection scan input and silently truncates, since scanning a
// prefix is still useful), truncating a JSON-RPC response body would
// corrupt the message instead of degrading gracefully - so crossing this
// cap is a hard error, not a silent truncation. It's a var, not a const,
// so tests can exercise the cap without needing a genuinely huge body.
var maxResponseBodyBytes int64 = 10 << 20 // 10MiB

// maxResponseHeaderBytes bounds the total size of a single response's
// headers. 64KiB is several times what a real server sends, even with a
// handful of cookies and tracing headers.
const maxResponseHeaderBytes = 64 << 10

// cappedBody wraps a response body, failing with a clear error once more
// than limit bytes have been read from it, rather than truncating
// silently - see maxResponseBodyBytes for why a hard error is the right
// call here.
//
// Once the limit is crossed the error is sticky: every later Read fails
// immediately without touching the underlying body again, and the Read
// that crossed it only ever returns the bytes that still fit. Otherwise
// a caller that ignored (or retried past) the first error could keep
// pulling an endless body through it forever, and would see more than
// limit bytes in total either way.
type cappedBody struct {
	io.ReadCloser
	limit int64
	read  int64
	err   error
}

func (b *cappedBody) Read(p []byte) (int, error) {
	if b.err != nil {
		return 0, b.err
	}
	// Ask for at most one byte past what's still allowed: enough to
	// notice the body is over the limit without reading further.
	if remaining := b.limit - b.read + 1; int64(len(p)) > remaining {
		p = p[:remaining]
	}
	n, err := b.ReadCloser.Read(p)
	b.read += int64(n)
	if b.read > b.limit {
		b.err = fmt.Errorf("response body exceeded %d bytes", b.limit)
		return n - int(b.read-b.limit), b.err
	}
	return n, err
}
