// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package main

import (
	"fmt"
	"os"

	hp "github.com/hashicorp/boundary/sdk/plugins"
	"github.com/paktek123/hadd/internal/host/alicloudecs"
)

func main() {
	if err := hp.ServePlugin(alicloudecs.New()); err != nil {
		fmt.Println("Error serving plugin", err)
		os.Exit(1)
	}
}
