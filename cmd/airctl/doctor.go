package main

import (
	"fmt"
	"os"
	"runtime"

	ctlserver "github.com/A1rcreach/AirCLI-CTL/internal/control/server"
	"github.com/spf13/cobra"
)

func doctorCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "doctor",
		Short: "Check host prerequisites, sockets, and database health",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out := cmd.OutOrStdout()
			l := installLayout()
			check := func(name string, ok bool, detail string) {
				mark := "OK"
				if !ok {
					mark = "WARN"
				}
				fmt.Fprintf(out, "[%s] %-22s %s\n", mark, name, detail)
			}
			check("os/arch", runtime.GOOS == "linux", runtime.GOOS+"/"+runtime.GOARCH)
			_, sockErr := os.Stat(ctlserver.LocalSocket)
			check("ctl.local_socket", sockErr == nil, ctlserver.LocalSocket)
			_, ctlErr := os.Stat(l.ControlDB())
			check("control.db", ctlErr == nil, l.ControlDB())
			_, hostErr := os.Stat(l.DB())
			check("host.db", hostErr == nil, l.DB())
			_, lsmErr := os.ReadFile("/sys/kernel/security/lsm")
			check("kernel.lsm", lsmErr == nil, "/sys/kernel/security/lsm")
			return nil
		},
	}
}
