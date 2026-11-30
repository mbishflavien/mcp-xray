// Command authbypass is compiled to a WASI module (GOOS=wasm GOARCH=wasip1)
// and run sandboxed by the host via wazero. It never touches the network or
// filesystem: it reads a probeproto.MutationRequest on stdin and writes a
// probeproto.MutationResponse to stdout.
package main

import (
	"os"

	"github.com/mbishflavien/mcp-xray/internal/probeproto"
	"github.com/mbishflavien/mcp-xray/internal/probes/authbypass"
)

func main() {
	probeproto.RunMutationGenerator(os.Stdin, os.Stdout, authbypass.Generate)
}
