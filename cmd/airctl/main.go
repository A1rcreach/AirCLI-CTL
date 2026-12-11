// Command airctl is the airctl client and (as "airctl daemon") the root
// control-plane daemon. This file is the composition root.
package main

import (
	"fmt"
	"os"
)

// version is set at build time with -ldflags "-X main.version=…".
var version = "dev"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Println(version)
		return
	}
	fmt.Fprintln(os.Stderr, "airctl: not yet wired")
	os.Exit(1)
}
