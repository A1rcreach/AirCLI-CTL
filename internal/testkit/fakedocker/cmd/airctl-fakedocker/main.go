// Command airctl-fakedocker stands in for dockerd in the harness
// (package fakedocker).
package main

import (
	"fmt"
	"os"

	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakedocker"
)

func main() {
	if err := fakedocker.Run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "airctl-fakedocker:", err)
		os.Exit(1)
	}
}
