package main

import (
	"os"

	"github.com/spf13/cobra"

	"github.com/A1rcreach/AirCLI-CTL/cmd/airctl/credexec"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
)

// credexecCmd is the hidden launcher units use for env:/arg: credential
// delivery.
func credexecCmd() *cobra.Command {
	return &cobra.Command{Use: service.CredExecCommand, Hidden: true, DisableFlagParsing: true,
		Run: func(_ *cobra.Command, args []string) {
			os.Exit(credexec.Main(args, os.Stderr))
		}}
}
