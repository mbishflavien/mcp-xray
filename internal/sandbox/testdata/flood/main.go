// Command flood is a hostile WASI fixture for sandbox tests: it writes
// to stdout (or to stderr, if stdin is exactly "stderr") forever,
// ignoring every write error. It stands in for a probe that's been
// driven into a runaway output loop, so sandbox_test.go can prove Run
// bounds how much of a module's output the host ever buffers. It is not
// one of mcp-xray's real probes and is not built by
// scripts/build-probes.sh; rebuild it manually with:
//
//	GOOS=wasip1 GOARCH=wasm go build -trimpath -buildvcs=false -o ../flood.wasm .
package main

import (
	"bytes"
	"io"
	"os"
)

func main() {
	in, _ := io.ReadAll(os.Stdin)
	out := os.Stdout
	if string(in) == "stderr" {
		out = os.Stderr
	}
	chunk := bytes.Repeat([]byte("A"), 64<<10)
	for {
		out.Write(chunk)
	}
}
