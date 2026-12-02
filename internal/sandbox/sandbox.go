// Package sandbox runs probes as WASI modules via wazero: no filesystem, no
// network, no clock access beyond what WASI requires to start — just
// stdin/stdout, a bounded amount of memory, and a hard execution deadline.
// A malicious or compromised MCP server can feed adversarial data into a
// probe (for example, a pathological JSON schema) without that probe being
// able to touch the host, exhaust its memory, or hang it forever.
package sandbox

import (
	"bytes"
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
)

// DefaultTimeout is a sensible default for Run's timeout parameter: generous
// for a probe doing in-memory parsing/generation, short enough that a
// malicious input can't hang the scan indefinitely.
const DefaultTimeout = 30 * time.Second

// memoryLimitPages caps a probe's WASI linear memory at 16MiB (16MiB /
// 64KiB-per-page). wazero's default is 4GB; a probe generating payloads
// from an adversarial schema has no legitimate reason to need anywhere
// near that.
const memoryLimitPages = 256

// compilationCache holds compiled WASI modules, shared across every Run
// call for the lifetime of the process. It caches only compiled bytecode,
// never instance state (memory, globals) - every call still gets its own
// fresh Runtime and a fresh module instance (see the explicit
// CompileModule/InstantiateModule split in Run, and why it matters), so
// this changes nothing about isolation between calls, only how often the
// same bytes get recompiled. There's no cache-poisoning concern either:
// the only bytes ever passed to Run are mcp-xray's own //go:embed'd
// probe binaries, never anything derived from the server being
// scanned. Never explicitly closed - mcp-xray is a one-shot CLI, so the
// cache's lifetime is just the process's.
var (
	compilationCacheOnce sync.Once
	compilationCache     wazero.CompilationCache
)

func sharedCompilationCache() wazero.CompilationCache {
	compilationCacheOnce.Do(func() {
		compilationCache = wazero.NewCompilationCache()
	})
	return compilationCache
}

// Run instantiates the given WASI module, feeds it input on stdin, and
// returns whatever it wrote to stdout. Each call gets a fresh runtime
// and module instance, so probes cannot share state between runs - only
// the one-time cost of compiling wasmBinary's bytecode is shared, via
// sharedCompilationCache. If the module hasn't finished within timeout,
// it is forcibly closed and Run returns an error instead of blocking
// forever.
func Run(ctx context.Context, wasmBinary []byte, input []byte, timeout time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	runtimeConfig := wazero.NewRuntimeConfig().
		// Without this, a probe stuck in a tight loop (buggy, or crafted
		// from an adversarial input) can block its goroutine, and
		// potentially its OS thread, forever: ctx cancellation is
		// otherwise cooperative, not preemptive. See wazero's own doc on
		// WithCloseOnContextDone for why this matters for untrusted Wasm.
		WithCloseOnContextDone(true).
		WithMemoryLimitPages(memoryLimitPages).
		WithCompilationCache(sharedCompilationCache())
	runtime := wazero.NewRuntimeWithConfig(ctx, runtimeConfig)
	defer runtime.Close(ctx)

	if _, err := wasi_snapshot_preview1.Instantiate(ctx, runtime); err != nil {
		return nil, fmt.Errorf("instantiate WASI: %w", err)
	}

	// Compiling and instantiating separately (rather than the one-step
	// InstantiateWithConfig) matters here: InstantiateWithConfig compiles
	// implicitly and marks the result closeWithModule=true, which deletes
	// it from the engine (and so from sharedCompilationCache) as soon as
	// this call's runtime closes - silently defeating the whole point of
	// sharing a cache across calls. Compiling explicitly leaves the
	// cached entry alone; only this call's own Runtime/module instance
	// goes away.
	compiled, err := runtime.CompileModule(ctx, wasmBinary)
	if err != nil {
		return nil, fmt.Errorf("compile probe: %w", err)
	}

	// The module's own memory is capped by memoryLimitPages, but whatever
	// it writes to stdout/stderr lands in host memory, outside that cap.
	// A probe driven into a runaway output loop must not be able to grow
	// those buffers without bound: crossing stdout's cap kills the module
	// (via ctx and WithCloseOnContextDone) and fails the run; stderr,
	// which only ever feeds an error message, is just truncated.
	ctx, kill := context.WithCancel(ctx)
	defer kill()
	stdout := &cappedWriter{limit: maxStdoutBytes, onOverflow: kill}
	stderr := &cappedWriter{limit: maxStderrBytes}
	config := wazero.NewModuleConfig().
		WithStdin(bytes.NewReader(input)).
		WithStdout(stdout).
		WithStderr(stderr)
		// No WithFS, no WithEnv, no network import: the module has no
		// filesystem, environment, or network access.

	_, err = runtime.InstantiateModule(ctx, compiled, config)
	if stdout.overflowed {
		return nil, fmt.Errorf("run probe: output exceeded %d bytes", maxStdoutBytes)
	}
	if err != nil {
		return nil, fmt.Errorf("run probe: %w (stderr: %s)", err, stderr.buf.String())
	}
	return stdout.buf.Bytes(), nil
}

// maxStdoutBytes bounds how much a probe may write to stdout. The
// largest legitimate output is schema-fuzz's: up to maxSchemaFields (200)
// fields, each with a 100KB oversized-string mutation, so ~20MB, plus
// JSON overhead - 64MiB leaves ample headroom while still bounding a
// runaway. A var so tests can shrink it.
var maxStdoutBytes = 64 << 20

// maxStderrBytes bounds how much of a probe's stderr is kept for an
// error message. Nothing parses it; it only has to be enough to explain
// a failure.
var maxStderrBytes = 64 << 10

// cappedWriter buffers at most limit bytes. Past that, it keeps nothing
// more and, if onOverflow is set, calls it once (Run uses that to kill
// the module) and fails the write; without onOverflow it silently
// discards the excess, which suits stderr. The module is single-
// threaded, and wazero calls these from the goroutine running it, so no
// locking is needed.
type cappedWriter struct {
	buf        bytes.Buffer
	limit      int
	onOverflow func()
	overflowed bool
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	if room := w.limit - w.buf.Len(); len(p) > room {
		w.buf.Write(p[:max(room, 0)])
		if w.onOverflow == nil {
			return len(p), nil
		}
		if !w.overflowed {
			w.overflowed = true
			w.onOverflow()
		}
		return max(room, 0), fmt.Errorf("output exceeded %d bytes", w.limit)
	}
	return w.buf.Write(p)
}
