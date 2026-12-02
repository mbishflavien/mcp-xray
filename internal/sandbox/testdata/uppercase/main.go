// Command uppercase is a trivial WASI fixture for sandbox tests: it
// upper-cases stdin and writes it to stdout, then exits. It exists only
// so sandbox_test.go has a second, genuinely different binary to prove
// Run's shared compilation cache is keyed per binary, not a single
// global slot. It is not one of mcp-xray's real probes and is not built
// by scripts/build-probes.sh; rebuild it manually with:
//
//	GOOS=wasip1 GOARCH=wasm go build -trimpath -buildvcs=false -o ../uppercase.wasm .
package main

import (
	"bytes"
	"io"
	"os"
)

func main() {
	in, err := io.ReadAll(os.Stdin)
	if err != nil {
		os.Exit(1)
	}
	os.Stdout.Write(bytes.ToUpper(in))
}
