# mcp-xray

A security and compliance inspector for [MCP](https://modelcontextprotocol.io) servers.

Point it at an MCP server - over stdio, or over HTTP (`--url`) - and it:

- Introspects every tool, resource, and prompt the server advertises.
- Generates adversarial payloads from each tool's input schema (type
  confusion, oversized strings, path traversal, null bytes, SQL/shell/template
  injection strings, numeric boundaries like -1 and 2^63, a string where a
  number or boolean belongs, mass assignment, missing required fields), actually
  calls the tool with each one, and classifies the real result.
- Looks for broken object/function-level authorization: any field in a
  tool's schema shaped like an identity, a role, or a credential gets a
  forged value (someone else's id, `role: "admin"`, a blank token), and a
  silently-accepted bypass attempt is flagged High.
- Bursts every tool with the same benign, valid-looking arguments several
  times in a row: a tool that crashes or hangs under that repeated load is
  flagged High, and one that shows no sign of being rate-limited at all
  (no rejection, no growing latency) is flagged Low as a missing control.
- Calls every tool once with a benign argument set and inspects the
  response text for content shaped like an attempt to hijack whatever LLM
  reads it next: override phrases, forged chat-template delimiters,
  exfiltration directives, or invisible Unicode tricks.
- Gates every call through a destructive-tool-name safety policy first, so a
  probe can't actually invoke something like `delete_all_records` without an
  explicit `--allow-tool` opt-in.
- Scores the outcome by severity and reports it as text (most severe
  first, under a per-severity count), JSON, or SARIF (`--format`). SARIF
  output carries one `driver.rules` entry per check with a GitHub
  `security-severity`, and a `partialFingerprints` hash of rule + tool
  that stays the same across rescans, so code scanning tracks an alert
  instead of reopening it every run. `--fail-on <severity>` gates CI; with
  `--dashboard` the scan shows live in a terminal UI instead.
- `--probes` runs only the named probes (for example
  `--probes prompt-injection`, which makes one benign call per tool and
  nothing adversarial). An unknown name is an error, never silently
  skipped.

## Status

The schema-fuzz probe closes the full loop end to end: generate mutations,
call the real tool, classify the outcome (a healthy rejection, a silently
accepted invalid input, an internal error, a hang, or a crash), and emit a
scored Finding. Verified against a real MCP server (`cmd/example-server`),
including a mutation that genuinely crashes the target process and one that
genuinely hangs past the per-call timeout.

Known limitation: if one probe crashes a tool, mcp-xray doesn't reconnect.
The scan stops retrying further calls against *that* tool once it crashes,
but every remaining tool's (and every remaining probe's) first call can
still surface one "crash" finding of its own for the rest of the whole
scan - that's fallout from the connection already being dead, not an
independently discovered bug. Treat the *first* crash finding in a report
as the real one. (Tools are listed alphabetically regardless of
registration order, so in `example-server`, `leaky_counter` crashes first,
under the rate-limit probe's own burst, and poisons every tool and probe
after it - confirmed by disabling its panic and re-running, which lets
rate-limit finish cleanly against every tool and lets schema-fuzz's own
null-byte mutation against `process` become the scan's first crash
instead, exactly as it was before the rate-limit probe existed. Either
way, `slow_echo` and `throttled_echo` end up inheriting whichever crash
happened first, rather than showing their own genuine timeout or rejection
- the same fallout, just with a different, alphabetically-earlier trigger.)

The auth-bypass probe (`internal/probes/authbypass`) finds candidate fields
by name (`account_id`, `role`, `token`, and similar) rather than by any real
understanding of a tool's authorization model, so it can both miss a real
bypass hiding behind an oddly-named field and flag a field that only looks
identity-shaped. It still only forges values inside a tool's *arguments* -
even now that a real credential-bearing transport exists (`--url` with
`-header "Authorization: ..."`), there's no probe yet that tries stripping
or tampering with a transport-level credential; it tests the one thing
that's testable today regardless of transport: whether an implausible
argument value is honored instead of rejected.
Verified against `get_account` in `cmd/example-server`, a tool that returns
account data for whatever `account_id` and `role` it's given with no check
at all - both a High `auth_bypass_identity` and a High `auth_bypass_privilege`
finding fire against it.

The rate-limit probe (`internal/probes/ratelimit`, a `probe.ServerProbe`
rather than a `probe.ToolProbe`) calls every tool with the same benign,
valid-looking arguments several times in a row and never attributes the
*first* call's outcome to the burst: a tool that's already broken,
already rejects, or is already blocked on one valid call isn't a
rate-limiting finding - schema-fuzz and auth-bypass already cover "this
tool is broken" on their own terms. Its "no rate limiting observed"
finding relies on a deliberately crude latency-growth heuristic (comparing
the burst's first half against its second), documented as such in
`ratelimit_probe.go`'s own threshold constants: a server whose real limit
only kicks in past the burst size, or one that just happens to slow down
for an unrelated reason, can fool it either way. `cmd/mcp-xray` runs it
*before* schema-fuzz/auth-bypass specifically so its burst (and the
latency it measures) lands on a still-fresh connection rather than one
already hammered by adversarial payloads. Verified against
`cmd/example-server`: `get_account` and `greet` (no rate limiting at all)
each flag Low `rate_limit_absent`; `leaky_counter` (crashes on its 4th
call, simulating unbounded resource use under load) flags High
`rate_limit_dos`; `delete_all_records` flags Info `rate_limit_skipped_unsafe`,
same as the other two probes; and `throttled_echo` (a well-behaved tool
that rejects calls past its 3rd) produces no finding at all, confirmed by
a dedicated unit test since `leaky_counter`'s crash - alphabetically
earlier - ends the live connection before the probe's own loop reaches it
in a default run.

The prompt-injection probe (`internal/probes/promptinjection`) calls each
tool once with a benign argument set - reusing `BaselineArgs`, the same
generator the rate-limit probe uses, rather than compiling a fourth
near-identical WASI module - and, only if that call cleanly succeeds,
scans the response text for content shaped like an attempt to hijack
whatever LLM reads it next. It's the one probe with no WASI sandboxing of
its own: nothing in it parses a tool's schema, so there's no
attacker-controlled schema-parsing logic to protect; what it does bound is
how much of the (attacker-controlled, potentially huge) response text it
ever scans (`maxScanLen`, 50,000 bytes). Because the argument sent is
always the tool's own benign baseline, never one of schema-fuzz's
adversarial payloads, a match can never be mcp-xray's own probe string
reflected back - anything found is something the server chose to say on
its own. Four categories, each independently reportable:
`prompt_injection_instruction_override` and `_exfiltration` (High, each
with a small documented false-positive risk - see
`internal/probes/promptinjection/detect.go`); `_role_impersonation` and
`_hidden_content` (Critical, essentially never legitimate in real tool
output). Verified against `cmd/example-server`: `get_notes` (a note
combining an override phrase, a forged `<|system|>` delimiter, and an
exfiltration directive in one payload - realistic, since real
indirect-injection attempts often stack techniques) fires all three of
the first kinds; `get_signature` (a payload hidden entirely in zero-width
Unicode characters) fires `_hidden_content` alone; every other tool
produces no prompt-injection finding at all. A default scan doesn't show
this cleanly end to end - `leaky_counter`'s crash under the rate-limit
probe (which runs first) ends the connection before this probe's turn,
the same cascade the "known limitation" paragraph above describes - so
this was verified with a standalone runner built from the public API
(`scan.NewRunner` with only this probe) against the real
`cmd/example-server` binary, confirming the four findings above with no
other probe's crash in the way.

### WASI compilation caching

`internal/sandbox.Run` used to recompile the given `.wasm` binary from
scratch on every single call - correct, but slow, and the documented
cause of the memory-pressure test flakiness this project's own "Getting
started" section used to warn about. Fixed with
`wazero.CompilationCache` (`wazero.NewCompilationCache()`), shared across
every call for the process's lifetime via `RuntimeConfig.WithCompilationCache`.
It caches only compiled bytecode, never instance state (memory,
globals), so `Run`'s existing per-call isolation - a fresh `Runtime` and
a fresh instantiation every time, no state shared between calls - is
completely unaffected; the only `.wasm` bytes ever passed to `Run` are
mcp-xray's own `//go:embed`ded binaries, never anything derived from the
server being scanned, so there's no cache-poisoning surface either.

Getting this right took one real correction: the obvious one-line change
(adding `.WithCompilationCache(...)` to the existing `InstantiateWithConfig`
call) measured as *no improvement at all*. Instrumenting the actual cost
breakdown showed why - `InstantiateWithConfig` compiles implicitly and
marks the result `closeWithModule=true`, which deletes the compiled
module from the engine (and so from the shared cache) the moment that
call's `Runtime` closes, erasing what it had just cached before any
later call could ever reuse it. Compiling explicitly
(`runtime.CompileModule`) and instantiating that result separately
(`runtime.InstantiateModule`) avoids this: that flag never gets set, so
a call's own `Runtime`/module instance still goes away on `Close`, but
the cached compiled module does not.

Measured, not assumed: `go test ./internal/probes/...` - the exact
suite the memory-pressure warning below is about - went from timing out
after 121s (under the same memory pressure that warning describes) to
passing reliably in ~20s. A full scan's findings were confirmed
byte-for-byte identical before and after (a pure performance change
should never alter behavior).

### The default destructive-keyword list

`internal/safety.DefaultKeywords` (the names `KeywordPolicy` blocks by
default - see `--allow-tool` above) covered data destruction (delete,
drop, destroy, remove, purge, truncate, wipe, erase, format) but missed
process and access destruction, which are just as one-way: a tool named
`kill_session`, `shutdown_server`, `revoke_token`, `disable_feature`, or
`reset_password` would have gone through with no gate at all. Widened to
cover both. Widening a default-deny list like this is strictly safer,
never less safe - a tool blocked by mistake is still reachable per-tool
via `--allow-tool`.

Names aren't the only signal. A tool its own server annotates
`destructiveHint: true` is blocked too, even with an innocuous name
(`cleanup_cache`). The MCP spec warns against trusting an untrusted
server's annotations, but this only ever uses one to *add* a block:
`destructiveHint: false` never un-blocks a keyword match, and an absent
hint (whose spec default is also "true") doesn't block on its own, or
nearly every tool would be.

The gate itself fails closed. With a policy configured, a call naming a
tool that isn't in the server's advertised list is blocked (the policy
can't vet what it can't see), and when a server advertises the same name
more than once, every entry must pass - so a benign-looking duplicate
listed first can't launder a destructive one through.

### The HTTP transport

`internal/inspector.ConnectHTTP` connects over the MCP Streamable HTTP
transport (`--url`) instead of spawning a command over stdio
(`ConnectCommand`). Every probe, the safety policy, and the report
pipeline are transport-agnostic - `Session` wraps an `*mcp.ClientSession`
regardless of which `mcp.Transport` opened it - so nothing above
`internal/inspector` needed to change.

The threat model here is different from every other probe's: the hostile
input isn't the target's JSON-RPC content, it's the target's raw HTTP
behavior. `ConnectHTTP` treats the server being scanned as fully
adversarial at the transport level too:

- Explicit `DialContext`/`TLSHandshakeTimeout`/`ResponseHeaderTimeout`
  (reusing `--timeout`) instead of net/http's unbounded defaults, so a
  server that never completes a handshake or never sends headers can't
  hang the scan indefinitely. Verified against a handler that never
  responds: the attempt fails in `--timeout`, not whatever the context
  deadline happens to be.
- Redirects are refused outright (`CheckRedirect` always errors), not
  just capped - a redirected request would otherwise carry whatever
  `-header` values were configured (a bearer token, say) to a
  server-chosen host.
- The standalone SSE stream is disabled (`DisableStandaloneSSE`):
  mcp-xray takes one `Snapshot` up front and never acts on a
  server-initiated message afterward, so there's no reason to hold open
  one more long-lived connection a malicious server could otherwise use
  against it.
- Every response body is capped at 10MiB (`maxResponseBodyBytes`); unlike
  the prompt-injection probe's `maxScanLen`, crossing this cap is a hard
  error rather than a silent truncation, since truncating a JSON-RPC
  response would just corrupt the message instead of degrading
  gracefully.
- Response headers are capped too (64KiB, `maxResponseHeaderBytes`) -
  the body cap never sees them, and net/http's client default is 10MiB
  per response. The body cap is sticky: once crossed, every later read
  fails without touching the server's stream again.
- `-header` flags are validated before any connection is attempted: the
  name must be an RFC 9110 token, the value may contain no control byte
  but tab (CR/LF is the classic injection pair, but NUL and friends
  matter to proxies too), headers that control framing or MCP session
  state (`Host`, `Content-Length`, `Transfer-Encoding`, `Connection`,
  `Content-Type`, `Accept`, `Mcp-Session-Id`, ...) can't be overridden,
  and the same header given twice - even differing only in case - is an
  error rather than whichever one Go's randomized map order picks.
- Credentials never leak or travel in the clear: no `-header` parse
  error ever echoes the value, a password in the URL's userinfo is
  redacted from every error, and `-header` or URL credentials over plain
  `http://` are refused unless the host is loopback (`localhost` or a
  loopback IP) - use `https://` or a local tunnel otherwise.
- `--url` must name a host: `http:///mcp` or `https:` are rejected
  instead of left to whatever net/http does with an empty one.

**`-insecure-skip-tls-verify` disables TLS certificate verification
entirely for that scan.** It defaults to `false` - a self-signed
certificate is rejected unless you pass this flag explicitly - and it
exists for exactly one case: scanning a server you control that happens
to use a self-signed certificate (a local dev instance, a staging
environment without a real cert). Passing it against anything else
means mcp-xray can no longer tell the real server from an
attacker-in-the-middle impersonating it, which defeats the point of
using HTTPS for this scan at all.

Verified against `cmd/example-server -http`: `--url
http://localhost:<port>` produces the exact same 23 findings, in the same
order, as the equivalent stdio run against the same binary - including
the full cascading-crash chain (`leaky_counter`'s `rate_limit_dos: crash`
first, poisoning every tool and probe after it, exactly as documented
above). Getting there surfaced a real bug, not just a transport
difference: `probe.Classify` originally mapped *any* `*jsonrpc.Error` that
wasn't `CodeInternalError` straight to `OutcomeToolError` (a healthy
rejection, not reportable) - which also caught code -32005
("rejected by transport"), the code go-sdk's Streamable HTTP client uses
to wrap a dead connection or a dial failure so one failed call doesn't
tear down the whole session. A server dying mid-scan over HTTP read as a
healthy rejection on every call afterward instead of the crash it
actually was, silently hiding exactly the kind of finding mcp-xray exists
to catch. Fixed by classifying that specific code as `OutcomeCrash`
before the generic JSON-RPC-error branch runs.

### The live dashboard

`--dashboard` replaces the one-shot text/JSON/SARIF report with a
terminal UI (`dashboard` package, built on
[Bubble Tea](https://github.com/charmbracelet/bubbletea)) that updates
while the scan is still running: which probe and tool are active, an
elapsed-time clock, a spinner, findings counted by severity as they
arrive, and the most recent ones by title.

`scan.Runner` didn't have any way to report progress mid-scan before
this - `Run` only ever returned once every probe had finished. Rather
than build a second, parallel "observable" runner, `scan.Options` gained
one field, `OnEvent func(Event)`, that `Run` calls synchronously at five
points (a probe starting, a tool starting, a Finding, a probe finishing,
and a terminal `EventScanDone` carrying everything `Run` is about to
return). It's nil by default, so every existing caller - the CLI's
text/JSON/SARIF paths, `scan_test.go`'s own tests - is unaffected.
`cmd/mcp-xray` runs `Run` in a goroutine feeding a buffered channel from
`OnEvent`, and `dashboard.Model` reads it with the standard Bubble Tea
"re-issue a `tea.Cmd` that reads one channel message" pattern - the model
itself stays a plain, synchronous state machine its own tests drive
directly with synthetic events, no real terminal required.

One real limitation falls straight out of `probe.ServerProbe`'s existing
shape: a `ServerProbe` like rate-limit has no per-tool granularity to
report mid-call, so all of its Findings arrive in one `EventFinding`
batch when `RunServer` returns rather than streaming in - confirmed by
actually watching the dashboard against `example-server`: it sits on
"running: rate-limit" with no tool name and `findings: 0` for the whole
time rate-limit bursts every tool internally, then everything appears at
once. This is a real, documented tradeoff, not a bug - fixing it would
mean changing `ServerProbe`'s interface, out of scope here.

Every attacker-controlled string the dashboard renders - `ServerName`/
`ServerVersion`, the currently running tool's name, every Finding's
`Target`/`Title`, a probe error's text - is run through
`report.SanitizeForTerminal` (exported from `report/text.go` for exactly
this) before reaching lipgloss, the same control-character stripping
`report.Text()`'s one-shot writer already does. A live, constantly
redrawing view is if anything a more direct target for a terminal-escape
injection than a single printed report.

Verified by actually running it against `cmd/example-server`: the live
view renders real ANSI terminal control sequences (cursor hide, redraw
in place) and updates every second even over a non-interactive
stdout, the spinner animates, the elapsed clock advances, and the
probe/tool status line tracks the real scan exactly as `scan.Event`
reports it. Quitting (`q`/ctrl+C) is covered by `dashboard`'s own unit
tests rather than an end-to-end run, since driving a real keypress into
a Bubble Tea program non-interactively needs a pty.

### Hardening against the server it's scanning

mcp-xray's own threat model is that the MCP server being scanned may be
malicious or compromised, not just buggy - so mcp-xray has to defend
itself against that server, not only probe it. A security-tooling-focused
pass found and fixed several gaps in that:

- The WASI sandbox had no execution deadline or memory cap. `ctx`
  cancellation in wazero is cooperative, not preemptive, so a probe stuck
  in a loop (driven by an adversarial input) could hang its goroutine
  forever. `Run` now enforces both (`WithCloseOnContextDone`, a 16MiB
  memory limit).
- A schema with an enormous number of properties could make the
  schema-fuzz probe generate an unbounded number of mutations - each one
  a real `CallTool` against the target, one of them a 100KB string.
  Capped at 200 fields.
- A tool's own response (or error text) was copied verbatim into a
  Finding's `Evidence` with no length limit. Capped at 2000 bytes.
- The text report printed `ServerName`, `ServerVersion`, a tool's name,
  and `Evidence` - all attacker-controlled - straight to the terminal. A
  malicious server could embed ANSI escape sequences (some terminals
  interpret these as commands) or forge fake report lines via embedded
  newlines. Now sanitized; JSON/SARIF needed no change since
  `encoding/json` already escapes control characters. Sanitizing covers
  Unicode's invisible format characters too - bidi overrides and
  isolates ("Trojan Source", which can make a finding appear to belong
  to a different tool) and U+2028/U+2029 line separators - and applies
  to errors printed to stderr, which quote tool names and server error
  messages just as often as the report does.
- The sandbox capped a probe's memory, but its stdout and stderr landed
  in unbounded host-side buffers. stdout is now capped at 64MiB (a
  runaway writer is killed at the cap, not at the 30s timeout) and
  stderr, which only feeds error messages, is truncated at 64KiB.
- An interrupted scan - Ctrl-C, or `q` in the dashboard - exits 1 even
  if `--fail-on` would have passed the partial findings, so a CI gate
  can never record a pass for a scan that didn't finish. The partial
  report is still written. Quitting the dashboard also actually stops
  the scan now, instead of leaving it calling tools in the background.
- The prompt-injection probe's `hidden_content` check now also catches
  bidi overrides and Unicode tag characters (U+E0000-U+E007F, the
  "ASCII smuggling" trick that spells out an invisible instruction many
  LLM tokenizers still read).
- `example-server` is deliberately vulnerable, so its `-http` mode only
  ever listens on loopback: `-http :8080` means 127.0.0.1:8080, and a
  non-loopback address is refused.
- Supply chain: CI's third-party actions are pinned to commit SHAs (a
  tag can be moved), the checkout token isn't persisted, `govulncheck`
  is pinned instead of `@latest`, and the vulnerable indirect
  `golang.org/x/text` was upgraded. The embedded probe `.wasm` files are
  built with `-trimpath -buildvcs=false`, which made them reproducible
  (byte-identical on Linux and Windows) and stopped them embedding the
  builder's home directory; CI rebuilds them and fails if the committed
  binaries don't match the source.
- `Snapshot`'s pagination had no cap on page count, so a server
  returning an endless `nextCursor` could grow it (and the scan that
  follows) without bound. Capped at 10,000 tools/resources/prompts, and
  separately at 1,000 pages per list - the item cap alone never fires
  for a server that answers every page empty with a fresh cursor.
- Over stdio nothing bounded the `initialize` handshake or the list
  requests after it, so a server that simply never answered hung the
  scan (and the CI job running it) forever. The handshake now has 30s
  and the whole `Snapshot` 60s; the session itself isn't bound by either.
- The server's self-reported name and version head every report and
  every dashboard redraw, so each is cut to 256 bytes.
- The Go toolchain itself was on go1.26.5, which `govulncheck` showed has
  15 reachable standard-library vulnerabilities (`net/http`,
  `crypto/tls`, `crypto/x509`, `net/url`, `net/textproto`,
  `encoding/asn1`). Upgraded to go1.26.11; `govulncheck ./...` now
  reports none.
- The rate-limit probe multiplies calls by a burst factor - the one
  resource-use risk it introduces that schema-fuzz/auth-bypass don't
  have - so `BurstSize x toolCount x CallTimeout` could otherwise stack
  up unbounded on a server with many slow or hanging tools. `RunServer`
  now tracks its own wall-clock time and stops starting any *new* tool's
  burst past a ceiling (`MaxDuration`, 2 minutes by default); a burst
  already in progress still finishes.
- That same probe's burst loop now checks for cancellation between
  calls, so canceling a scan (Ctrl-C) stops a burst immediately instead
  of grinding through its remaining calls - and a cancellation never
  gets misreported as a rate-limit finding.
- The prompt-injection probe inspects a tool's own response text, which
  is fully attacker-controlled and can be arbitrarily large. Capped at
  50,000 bytes (`maxScanLen`) before any pattern matching runs, and the
  evidence it reports is built from a small excerpt around the actual
  match rather than the whole response, so neither the scan itself nor
  the resulting report can be inflated by an oversized reply.
- The HTTP transport treats the server being scanned as adversarial at
  the transport level, not just in its JSON-RPC content: explicit
  dial/TLS-handshake/response-header timeouts instead of net/http's
  unbounded defaults, redirects refused outright (not just capped, since
  a configured `-header` value would otherwise follow one to a
  server-chosen host), the standalone SSE stream disabled (nothing
  mcp-xray does needs a server-initiated message mid-scan), and every
  response body capped at 10MiB (`maxResponseBodyBytes`) with a hard
  error rather than a silent truncation, since truncating a JSON-RPC
  body would corrupt it instead of degrading gracefully.

### Scan accuracy

A second pass looked at whether the probes test what they claim to:

- Mutations and auth-bypass fields were generated by ranging over a Go
  map, so their order - and the report's - changed from run to run, and
  the 200-field cap kept a different random subset each time. Both now go
  by property name, so two scans of an unchanged server report
  identically (only measured latencies differ).
- A JSON Schema `type` can be an array (`["integer", "null"]` for a
  nullable field). That failed to parse, and the probes silently
  generated nothing for the whole tool. The first non-null type is used now.
- The baseline arguments every mutation starts from filled a string with
  a placeholder even when the schema allowed only an `enum` of values,
  so a validating server rejected every mutation because of the baseline
  and never reached the field under test. Baselines now use the first
  enum value, then the declared `default`, then the placeholder.
- A tool name advertised twice was probed twice. It's now probed once;
  the safety gate still checks every listing of the name.
- mcp-xray's version is defined once (`internal/buildinfo`), so the
  `clientInfo` a scanned server sees always matches `--version` and SARIF.

## Getting started

```bash
./scripts/build-probes.sh                       # compile WASI probes to internal/probes/bin/*.wasm
go build -o bin/mcp-xray ./cmd/mcp-xray
go build -o bin/example-server ./cmd/example-server   # a minimal MCP server to try it on

./bin/mcp-xray --version                            # no -- or target needed
./bin/mcp-xray -- ./bin/example-server
./bin/mcp-xray --format sarif --fail-on high -- ./bin/example-server
./bin/mcp-xray --allow-tool delete_all_records -- ./bin/example-server
./bin/mcp-xray --probes prompt-injection,auth-bypass -- ./bin/example-server

# or point it at an MCP server over HTTP instead of a stdio command:
./bin/example-server -http :8080 &               # loopback only: it's deliberately vulnerable
./bin/mcp-xray --url http://localhost:8080 --
./bin/mcp-xray --url https://example.com/mcp -header "Authorization: Bearer $TOKEN" --   # credentials need https off-loopback

# or watch the scan live in a terminal UI instead of a one-shot report:
./bin/mcp-xray --dashboard -- ./bin/example-server
```

`go test ./...` instantiates a fresh WASI runtime per sandboxed call,
and `internal/probes`'s own test suite makes dozens of these back to
back - `internal/sandbox`'s shared compilation cache (see "WASI
compilation caching" above) means only the *first* one pays a real
compile cost now, not every single one, but on a severely
memory-constrained machine that first instantiation can still
occasionally produce a spurious `module closed with context deadline
exceeded` - the sandbox's own timeout firing because instantiation
itself was slow, not a failure in the code under test. If you hit that,
re-run `internal/probes`'s tests in smaller batches
(`go test ./internal/probes/ -run TestSchemaFuzz`, then
`-run TestAuthBypass`, and so on) rather than treating it as a real
failure.

Requires Go 1.26.11 or newer (see `go.mod`; earlier 1.26 patch releases
have reachable standard-library vulnerabilities).

## Architecture

Written in Go, using the official
[go-sdk](https://github.com/modelcontextprotocol/go-sdk) MCP client. Probes
that generate payloads run sandboxed as WASI modules via
[wazero](https://github.com/tetratelabs/wazero): no filesystem, network, or
environment access, just stdin/stdout, so a malicious or compromised target
can't use a probe to reach the host. The live dashboard (`--dashboard`) is
a terminal UI built with [Bubble Tea](https://github.com/charmbracelet/bubbletea),
not a web frontend.

The public packages (`findings`, `probe`, `scan`, `report`, `dashboard`,
`builtinprobes`) are deliberately kept outside `internal/`: Go's `internal/`
import rule means
anything under `internal/...` can only ever be imported from within this
module, so a type an out-of-tree package needs to reference has to live
outside it from the start.

```
cmd/
  mcp-xray/          CLI entry point: flags -> scan.Runner -> report.Writer,
                     or (--dashboard) -> scan.Runner -> dashboard.Model
  example-server/    minimal real MCP server, used to smoke-test the pipeline
  probes/            WASI probe sources (compiled by scripts/build-probes.sh):
                     schemafuzz/, authbypass/, and ratelimit/ - each a
                     package doc comment and a one-line main wrapping
                     probeproto.RunMutationGenerator

findings/            public: Finding, Severity
probe/               public: ToolCaller, Snapshot, Probe/ToolProbe/ServerProbe,
                     SafetyPolicy, BlockedError, Outcome + Classify()
scan/                public: Runner, the composition root that gates every
                     call through a SafetyPolicy and aggregates Findings;
                     Event/EventKind + Options.OnEvent for observing a
                     scan in progress (what the dashboard consumes)
report/              public: Result, Writer (Text/JSON/SARIF), ExitCode(),
                     SanitizeForTerminal()
dashboard/           public: Model, a Bubble Tea live view of a scan in
                     progress, built on scan.Options.OnEvent
builtinprobes/       public: constructs mcp-xray's own probes as probe.Probe
                     values, the one bridge from internal/ to the public API

internal/
  inspector/         MCP client wrapper: connect, introspect, CallTool
                     (inspector.go: stdio via ConnectCommand; http.go:
                     the Streamable HTTP transport via ConnectHTTP)
  safety/            KeywordPolicy, the default destructive-tool-name gate
  buildinfo/         mcp-xray's own version, the single definition -version,
                     SARIF, and the MCP clientInfo all read
  probeproto/        JSON wire types shared between the host and sandboxed
                     probes, plus RunMutationGenerator - the
                     read/unmarshal/call/marshal/write mechanics every
                     cmd/probes/* main wraps, extracted so it's tested
                     once instead of duplicated three times untested
  probes/            embeds compiled probe .wasm, runs it through the sandbox,
                     and adapts each into a probe.ToolProbe/ServerProbe
                     (schemafuzz_probe.go, authbypass_probe.go,
                     ratelimit_probe.go, promptinjection_probe.go)
  probes/schemashape/ the schema-fill helpers schemafuzz/authbypass/ratelimit
                     all share: parse a flat object schema, cap it, build a
                     minimal valid argument set (enum/default aware),
                     iterated in a fixed name order
  probes/schemafuzz/ the schema-fuzz mutation generator (plain Go, natively testable)
  probes/authbypass/ the auth-bypass mutation generator (plain Go, natively testable)
  probes/ratelimit/  the rate-limit probe's benign-baseline generator (plain
                     Go, natively testable)
  probes/promptinjection/ the prompt-injection probe's pattern matcher
                     (plain Go, natively testable, no WASI - nothing in it
                     parses a schema, so there's nothing to sandbox)
  sandbox/           runs a probe's .wasm as a sandboxed WASI module via
                     wazero, sharing one compilation cache across every
                     call so the same binary is never recompiled twice
```
