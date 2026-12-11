// Command airctl is the client CLI and (hidden) the airctld daemon.
package main

import (
	"fmt"
	"os"

	"github.com/A1rcreach/AirCLI-CTL/internal/cli"
)

var version = "dev"

func main() {
	lang := cli.Language(os.Args[1:], os.Getenv)
	root := cli.NewRoot(os.Stdout, os.Stdin, lang)
	root.Version = version
	addLocalCommands(root)
	cli.Localize(root, lang)
	err := root.Execute()
	if err != nil {
		fmt.Fprintln(os.Stderr, "airctl:", cli.ErrorText(err, lang))
	}
	os.Exit(cli.ExitCode(err))
}
