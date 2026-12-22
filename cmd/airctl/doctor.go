package main

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"os"
	"runtime"
	"time"

	hostsqlite "github.com/A1rcreach/AirCLI-CTL/internal/adapter/sqlite"
	ctlsqlite "github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/sqlite"
	ctlserver "github.com/A1rcreach/AirCLI-CTL/internal/control/server"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sqliteopen"
	"github.com/spf13/cobra"
)

func doctorCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "doctor",
		Short: "Check host prerequisites, sockets, SQLite integrity, and runtime tools",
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

			conn, dialErr := net.DialTimeout("unix", ctlserver.LocalSocket, 500*time.Millisecond)
			if dialErr == nil {
				_ = conn.Close()
			}
			check("ctl.local_socket", dialErr == nil, ctlserver.LocalSocket)

			checkSQLite("control.db", l.ControlDB(), ctlsqlite.RequireCurrent, check)
			checkSQLite("host.db", l.DB(), hostsqlite.RequireCurrent, check)

			_, lsmErr := os.ReadFile("/sys/kernel/security/lsm")
			check("kernel.lsm", lsmErr == nil, "/sys/kernel/security/lsm")

			_, sdErr := os.Stat("/run/systemd/system")
			check("systemd.running", sdErr == nil, "/run/systemd/system")

			_, dbusErr := os.Stat("/run/dbus/system_bus_socket")
			check("dbus.socket", dbusErr == nil, "/run/dbus/system_bus_socket")

			checkPath("bin.nft", []string{"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"}, check)
			checkPath("bin.docker", []string{"/usr/bin/docker", "/usr/local/bin/docker"}, check)
			return nil
		},
	}
}

func checkPath(name string, candidates []string, check func(string, bool, string)) {
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			check(name, true, p)
			return
		}
	}
	check(name, false, candidates[0])
}

func checkSQLite(name, path string, require func(context.Context, *sql.DB) error, check func(string, bool, string)) {
	st, err := os.Stat(path)
	if err != nil {
		check(name, false, err.Error())
		return
	}
	modeOK := st.Mode().Perm()&0o077 == 0
	check(name+".perm", modeOK, fmt.Sprintf("%#o", st.Mode().Perm()))

	db, err := sqliteopen.OpenReader(path, nil)
	if err != nil {
		check(name+".open", false, err.Error())
		return
	}
	defer db.Close()
	if err := require(context.Background(), db); err != nil {
		check(name+".version", false, err.Error())
	} else {
		check(name+".version", true, "stamp 1 (schema ok)")
	}
	var integrity string
	if err := db.QueryRow("PRAGMA integrity_check").Scan(&integrity); err != nil {
		check(name+".integrity", false, err.Error())
	} else {
		check(name+".integrity", integrity == "ok", integrity)
	}
}
