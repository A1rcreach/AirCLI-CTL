// Command airctl is the client CLI and (hidden) the airctld daemon.
package main

import (
	"fmt"
	"os"

	"github.com/A1rcreach/AirCLI-CTL/internal/cli"
)

var version = "dev"

func main() {
	root := cli.NewRoot(os.Stdout, os.Stdin)
	root.Version = version
	addLocalCommands(root)
	err := root.Execute()
	if err != nil {
		fmt.Fprintln(os.Stderr, "airctl:", err)
	}
	os.Exit(cli.ExitCode(err))
}
