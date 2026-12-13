// Command airctl-fakecaddy stands in for caddy in the harness (package
// fakecaddy): "airctl-fakecaddy run --config FILE --adapter caddyfile".
package main

import (
	"fmt"
	"os"

	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakecaddy"
)

func main() {
	a := os.Args[1:]
	if len(a) != 5 || a[0] != "run" || a[1] != "--config" || a[3] != "--adapter" || a[4] != "caddyfile" {
		fmt.Fprintln(os.Stderr, "usage: airctl-fakecaddy run --config FILE --adapter caddyfile")
		os.Exit(2)
	}
	if err := fakecaddy.Run(a[2]); err != nil {
		fmt.Fprintln(os.Stderr, "airctl-fakecaddy:", err)
		os.Exit(1)
	}
}
