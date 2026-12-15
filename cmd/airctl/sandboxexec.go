package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/A1rcreach/AirCLI-CTL/internal/sandbox"
)

// sandboxExecCmd runs a program confined (internal/sandbox): the control
// service starts its child as "airctl sandbox-exec --parent <its pid>
// --policy <json> -- program args...". The child exits at once when its
// parent is already gone (the window before Pdeathsig applies); Enter
// sets no_new_privs, restricts itself and execs the program, or fails
// and nothing runs.
func sandboxExecCmd() *cobra.Command {
	var parent int
	var policy string
	c := &cobra.Command{Use: "sandbox-exec --parent PID --policy JSON -- PROGRAM [ARGS...]", Short: "run a program confined (started by the control service)", Hidden: true,
		Args: cobra.MinimumNArgs(1), DisableFlagsInUseLine: true,
		RunE: func(cmd *cobra.Command, argv []string) error {
			if parent <= 0 || os.Getppid() != parent {
				return fmt.Errorf("sandbox-exec: the parent %d is gone (parent now %d)", parent, os.Getppid())
			}
			p, err := sandbox.ParsePolicy([]byte(policy))
			if err != nil {
				return err
			}
			return sandbox.Enter(p, argv, os.Environ())
		}}
	c.Flags().IntVar(&parent, "parent", 0, "the process that started this one")
	c.Flags().StringVar(&policy, "policy", "", "the sandbox policy (JSON)")
	return c
}
