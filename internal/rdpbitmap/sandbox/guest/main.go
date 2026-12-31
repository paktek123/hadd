// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Command guest is the decoder that runs inside the sandbox. It is built for
// wasip1 by scripts/rdp-decoder.sh.
package main

import (
	"os"

	"github.com/paktek123/hadd/internal/rdpbitmap/wire"
)

func main() {
	if wire.Serve(os.Stdin, os.Stdout) != nil {
		os.Exit(1)
	}
}
