package sandbox

import (
	"context"
	_ "embed"
	"strings"
	"testing"
	"time"
)

//go:embed testdata/echo.wasm
var echoWasm []byte

//go:embed testdata/uppercase.wasm
var uppercaseWasm []byte

//go:embed testdata/flood.wasm
var floodWasm []byte

// TestRunKillsAModuleFloodingStdout confirms a probe stuck writing to
// stdout forever is killed once it crosses maxStdoutBytes - promptly,
// not only when the much longer timeout finally fires - and that the
// host never buffers more than the cap.
func TestRunKillsAModuleFloodingStdout(t *testing.T) {
	old := maxStdoutBytes
	maxStdoutBytes = 1 << 20
	t.Cleanup(func() { maxStdoutBytes = old })

	start := time.Now()
	out, err := Run(context.Background(), floodWasm, nil, 30*time.Second)
	if err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("Run() of a stdout-flooding module = (%d bytes, %v), want an output-exceeded error", len(out), err)
	}
	if elapsed := time.Since(start); elapsed > 15*time.Second {
		t.Errorf("Run() took %v to stop a flooding module, want it killed at the cap, well before the 30s timeout", elapsed)
	}
}

// TestRunBoundsAModuleFloodingStderr confirms stderr - which only ever
// feeds an error message - is truncated at maxStderrBytes rather than
// buffered without limit while the module runs until its timeout.
func TestRunBoundsAModuleFloodingStderr(t *testing.T) {
	old := maxStderrBytes
	maxStderrBytes = 4 << 10
	t.Cleanup(func() { maxStderrBytes = old })

	_, err := Run(context.Background(), floodWasm, []byte("stderr"), 2*time.Second)
	if err == nil {
		t.Fatal("Run() of a module that never exits: want a timeout error, got nil")
	}
	if len(err.Error()) > maxStderrBytes+1024 {
		t.Errorf("error message is %d bytes, want stderr truncated to about %d", len(err.Error()), maxStderrBytes)
	}
}

func TestRunEchoesStdinToStdout(t *testing.T) {
	out, err := Run(context.Background(), echoWasm, []byte("hello"), DefaultTimeout)
	if err != nil {
		t.Fatalf("Run() error: %v", err)
	}
	if string(out) != "hello" {
		t.Errorf("Run() = %q, want %q", out, "hello")
	}
}

// TestRunRespectsTimeout confirms a module isn't given unbounded wall-clock
// time: an adversarial or buggy probe shouldn't be able to hang the scan
// forever. An already-expired timeout is a reliable way to exercise the
// "terminated by the deadline" path without a custom infinite-loop module.
func TestRunRespectsTimeout(t *testing.T) {
	_, err := Run(context.Background(), echoWasm, []byte("hello"), 1*time.Nanosecond)
	if err == nil {
		t.Error("Run() with an already-expired timeout: want an error, got nil")
	}
}

// TestRunReusesCompilationCacheCorrectly confirms the shared compilation
// cache (introduced for the sole purpose of skipping repeated
// recompilation of the same bytes) doesn't leak any state between
// calls: two sequential calls against the same binary, with different
// input, each still get their own correct, independent result.
func TestRunReusesCompilationCacheCorrectly(t *testing.T) {
	first, err := Run(context.Background(), echoWasm, []byte("first"), DefaultTimeout)
	if err != nil {
		t.Fatalf("Run() #1 error: %v", err)
	}
	if string(first) != "first" {
		t.Errorf("Run() #1 = %q, want %q", first, "first")
	}

	second, err := Run(context.Background(), echoWasm, []byte("second"), DefaultTimeout)
	if err != nil {
		t.Fatalf("Run() #2 error: %v", err)
	}
	if string(second) != "second" {
		t.Errorf("Run() #2 = %q, want %q - a cached compilation must not leak state from the first call", second, "second")
	}
}

// TestRunCachesMultipleDistinctBinariesCorrectly confirms the shared
// compilation cache is keyed per binary's content, not a single global
// slot that the second distinct probe binary would overwrite or
// collide with. mcp-xray embeds three real WASI probes
// (schema-fuzz/auth-bypass/rate-limit) that all go through this same
// cache concurrently with each other over a scan's lifetime.
func TestRunCachesMultipleDistinctBinariesCorrectly(t *testing.T) {
	echoOut, err := Run(context.Background(), echoWasm, []byte("hello"), DefaultTimeout)
	if err != nil {
		t.Fatalf("Run(echoWasm) #1 error: %v", err)
	}
	if string(echoOut) != "hello" {
		t.Errorf("Run(echoWasm) #1 = %q, want %q", echoOut, "hello")
	}

	upperOut, err := Run(context.Background(), uppercaseWasm, []byte("hello"), DefaultTimeout)
	if err != nil {
		t.Fatalf("Run(uppercaseWasm) error: %v", err)
	}
	if string(upperOut) != "HELLO" {
		t.Errorf("Run(uppercaseWasm) = %q, want %q", upperOut, "HELLO")
	}

	echoOut2, err := Run(context.Background(), echoWasm, []byte("world"), DefaultTimeout)
	if err != nil {
		t.Fatalf("Run(echoWasm) #2 error: %v", err)
	}
	if string(echoOut2) != "world" {
		t.Errorf("Run(echoWasm) #2 = %q, want %q - caching uppercaseWasm must not have clobbered echoWasm's cached entry", echoOut2, "world")
	}
}

func TestRunRespectsParentContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Run(ctx, echoWasm, []byte("hello"), DefaultTimeout)
	if err == nil {
		t.Error("Run() with an already-cancelled parent context: want an error, got nil")
	}
}
