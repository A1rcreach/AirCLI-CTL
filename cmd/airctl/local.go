package main

import "github.com/spf13/cobra"

// addLocalCommands registers commands that run in-process (daemon, admin, offline backup recovery).
func addLocalCommands(root *cobra.Command) {
	root.AddCommand(daemonCmd(), privdropCmd(), credexecCmd(), adminCmd(), ctlServiceCmd(), sandboxExecCmd())
	attachBackupOfflineCommands(root)
}
