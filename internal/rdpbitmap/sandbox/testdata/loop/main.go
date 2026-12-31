// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Command loop is a guest that reads a request and never answers.
package main

import "os"

var turns int

func main() {
	_, _ = os.Stdin.Read(make([]byte, 64))
	for {
		turns++
	}
}
