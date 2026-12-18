// Command airctl-fakekube stands in for a Kubernetes API server in the
// harness (package fakekube).
package main

import (
	"fmt"
	"os"

	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakekube"
)

func main() {
	if err := fakekube.Run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "airctl-fakekube:", err)
		os.Exit(1)
	}
}
