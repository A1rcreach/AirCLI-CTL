package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

func (e *env) renderServices(ss []api.ServiceInfo) {
	var rows [][]string
	for _, s := range ss {
		live := s.ActiveState
		if s.SubState != "" {
			live += "/" + s.SubState
		}
		state := "prepared"
		switch {
		case s.Origin == "registered":
			state = "registered"
		case s.Installed:
			state = "installed"
		}
		rows = append(rows, []string{s.Name, s.Kind, s.Origin, state, s.Unit, live, s.RunAs})
	}
	e.table("NAME\tKIND\tORIGIN\tSTATE\tUNIT\tLIVE\tRUN-AS", rows)
}

func kv(list []string, flag string) (map[string]string, error) {
	m := map[string]string{}
	for _, s := range list {
		k, v, ok := strings.Cut(s, "=")
		if !ok || k == "" {
			return nil, usagef("--%s expects KEY=VALUE, got %q", flag, s)
		}
		m[k] = v
	}
	return m, nil
}

// credentials parses --credential NAME=REF[,deliver=…].
func credentials(list []string) ([]api.ServiceCredential, error) {
	out := []api.ServiceCredential{}
	for _, s := range list {
		head, opts, _ := strings.Cut(s, ",")
		name, ref, ok := strings.Cut(head, "=")
		if !ok || name == "" {
			return nil, usagef("--credential expects NAME=REF[,deliver=file|env:KEY|arg:N] (REF: a secret reference), got %q", s)
		}
		c := api.ServiceCredential{Name: name, Ref: ref}
		if opts != "" {
			k, v, ok := strings.Cut(opts, "=")
			if !ok || k != "deliver" {
				return nil, usagef("--credential option must be deliver=…, got %q", opts)
			}
			c.Deliver = v
		}
		out = append(out, c)
	}
	return out, nil
}

// readSpec reads a contract from a JSON file (unknown fields refused).
func readSpec(file string) (api.ServiceSpec, error) {
	var s api.ServiceSpec
	b, err := os.ReadFile(file)
	if err != nil {
		return s, err
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return s, usagef("%s: %v", file, err)
	}
	return s, nil
}

func (e *env) serviceCreate() *cobra.Command {
	var s api.ServiceSpec
	var envs, envPaths, creds []string
	var fromFile string
	c := e.yesFlag(&cobra.Command{Use: "create NAME", Short: "create a managed service from its contract", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, a []string) error {
			req := s
			if fromFile != "" {
				var err error
				if req, err = readSpec(fromFile); err != nil {
					return err
				}
			}
			req.Name = a[0]
			var err error
			if len(envs) > 0 {
				if req.Exec.Env, err = kv(envs, "env"); err != nil {
					return err
				}
			}
			if len(envPaths) > 0 {
				if req.Exec.EnvPaths, err = kv(envPaths, "env-path"); err != nil {
					return err
				}
			}
			if len(creds) > 0 {
				if req.Credentials, err = credentials(creds); err != nil {
					return err
				}
			}
			return e.write(api.OpServiceCreate, api.ServiceCreateParams{ServiceSpec: req}, fmt.Sprintf("create service %s?", a[0]))
		}})
	f := c.Flags()
	f.StringVar(&s.Kind, "kind", "", "server|workspace|agents|container|system")
	f.StringVar(&s.Backend, "backend", "", "systemd (default)")
	f.StringVar(&s.Description, "description", "", "description")
	f.StringArrayVar(&s.Exec.Argv, "exec", nil, "argv element (repeat for each argument; argv[0] absolute or relative to the service dir)")
	f.StringVar(&s.Exec.WorkingDir, "workdir", "", "working directory relative to the service dir")
	f.StringArrayVar(&envs, "env", nil, "KEY=VALUE environment variable (repeatable; no secrets)")
	f.StringArrayVar(&envPaths, "env-path", nil, "KEY=REL environment path (repeatable)")
	f.StringVar(&s.Run.User, "run-user", "", "run-as user (default: the ops identity; needs a run-as approval)")
	f.StringVar(&s.Run.Group, "run-group", "", "run-as group")
	f.StringVar(&s.Unit.Restart, "restart", "", "on-failure|always|no")
	f.StringArrayVar(&s.Unit.ReadWritePaths, "rw-path", nil, "writable directory relative to the service dir (repeatable)")
	f.StringVar(&s.Unit.Hardening, "hardening", "", "strict (default) | relaxed (needs a sandbox approval)")
	f.StringArrayVar(&creds, "credential", nil, "NAME=REF[,deliver=file|env:KEY|arg:N]: deliver the referenced secret (repeatable)")
	f.StringArrayVar(&s.Monitor.Paths, "monitor-path", nil, "absolute path attributed to the service (repeatable)")
	f.IntSliceVar(&s.Monitor.Ports, "port", nil, "TCP port the service must listen on (repeatable)")
	f.StringArrayVar(&s.Monitor.Containers, "container", nil, "docker container (repeatable)")
	f.StringArrayVar(&s.Monitor.ExternalDeps, "external-dep", nil, "external dependency path (repeatable)")
	f.StringArrayVar(&s.DependsOn, "depends-on", nil, "dependency note (repeatable; stored and shown, never enforced)")
	f.StringVar(&fromFile, "from-file", "", "read the whole contract from a JSON file (flags then override)")
	return c
}

func (e *env) serviceUpdate() *cobra.Command {
	var fromFile string
	var revision int64
	c := e.yesFlag(&cobra.Command{Use: "update NAME", Short: "replace a service's contract (compare-and-swap)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			if fromFile == "" {
				return usagef("--from-file is required")
			}
			s, err := readSpec(fromFile)
			if err != nil {
				return err
			}
			s.Name = a[0]
			return e.write(api.OpServiceUpdate, api.ServiceUpdateParams{Spec: s, Revision: revision}, fmt.Sprintf("replace the contract of %s?", a[0]))
		}})
	c.Flags().StringVar(&fromFile, "from-file", "", "JSON contract (as printed by service show --json under spec)")
	c.Flags().Int64Var(&revision, "revision", 0, "expected current revision (0 = the revision authorized now)")
	return c
}

// serviceUninstall: service uninstall NAME [--restart|--no-restart]. An
// adopted unit needs the restart choice (D-11): a flag, or the [y/N]
// question on a terminal; without either (not a terminal, or --yes) it
// is a usage error, never a guess. A managed unit has no choice.
func (e *env) serviceUninstall() *cobra.Command {
	var restart, noRestart bool
	c := e.yesFlag(&cobra.Command{Use: "uninstall NAME", Short: "remove airctl's drop-in: a managed unit is stopped, disabled and removed; an adopted unit is released, restarted with its vendor settings only if chosen (--restart/--no-restart; record kept)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			if restart && noRestart {
				return usagef("use either --restart or --no-restart")
			}
			p := api.ServiceUninstallParams{Name: a[0]}
			if restart || noRestart {
				p.Restart = &restart
			}
			if p.Restart == nil {
				var r api.ServiceShowResult
				if _, err := e.fetch(api.OpServiceShow, api.NameParams{Name: a[0]}, &r); err != nil {
					return err
				}
				if r.Info.Origin == "adopted" {
					if !e.tty || e.yes {
						return usagef("%s", e.cat.T("cli.service.uninstall.choose", map[string]string{"name": a[0]}))
					}
					choice := e.ask(e.cat.T("cli.service.uninstall.restart", map[string]string{"name": a[0]}))
					p.Restart = &choice
				}
			}
			prompt := fmt.Sprintf("uninstall service %s? A managed unit is stopped, disabled and removed.", a[0])
			if p.Restart != nil && *p.Restart {
				prompt = fmt.Sprintf("uninstall service %s? An adopted unit that runs is RESTARTED with its vendor settings.", a[0])
			} else if p.Restart != nil {
				prompt = fmt.Sprintf("uninstall service %s? An adopted unit that runs keeps running with airctl's settings until its next restart.", a[0])
			}
			return e.write(api.OpServiceUninstall, p, prompt)
		}})
	c.Flags().BoolVar(&restart, "restart", false, "an adopted unit that runs is restarted with its vendor settings")
	c.Flags().BoolVar(&noRestart, "no-restart", false, "an adopted unit keeps running (with airctl's settings until its next restart)")
	return c
}

func (e *env) serviceShow() *cobra.Command {
	return &cobra.Command{Use: "show NAME", Short: "contract, facts and drift summary", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.ServiceShowResult
			return e.call(api.OpServiceShow, api.NameParams{Name: a[0]}, &r, func() {
				e.renderServices([]api.ServiceInfo{r.Info})
				b, _ := json.MarshalIndent(r.Spec, "", "  ")
				fmt.Fprintf(e.out, "revision: %d  plain: %t  approvals: %s\n", r.Info.Revision, r.Plain, strings.Join(r.Approvals, ","))
				if r.Stale {
					fmt.Fprintln(e.out, "the installed unit is behind the contract: run service install to apply it")
				}
				fmt.Fprintf(e.out, "contract:\n%s\n", b)
			})
		}}
}

// setDesired: `service set-desired NAME [flags]`. Only the given flags
// change; the rest is read from the current record first.
func (e *env) setDesired() *cobra.Command {
	var state, policy string
	var enabled bool
	c := e.yesFlag(&cobra.Command{Use: "set-desired NAME", Short: "set the desired state reconcile converges to", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, a []string) error {
			var si api.ServiceInfo
			asJSON := e.json
			e.json = false // the status read is internal; only the write is printed
			err := e.call(api.OpServiceStatus, api.NameParams{Name: a[0]}, &si, func() {})
			e.json = asJSON
			if err != nil {
				return err
			}
			if si.Desired == nil {
				return fmt.Errorf("service %s has no desired state", a[0])
			}
			d := *si.Desired
			f := cmd.Flags()
			if f.Changed("state") {
				d.State = state
			}
			if f.Changed("enabled") {
				d.Enabled = &enabled
			}
			if f.Changed("policy") {
				d.Policy = policy
			}
			return e.write(api.OpServiceSetDesired, api.ServiceSetDesiredParams{Name: a[0], Desired: d}, fmt.Sprintf("set desired state of %s?", a[0]))
		}})
	f := c.Flags()
	f.StringVar(&state, "state", "", "running|stopped")
	f.BoolVar(&enabled, "enabled", true, "whether the unit must be enabled (--enabled=false)")
	f.StringVar(&policy, "policy", "", "report|apply|auto")
	return c
}

func (e *env) serviceCmd() *cobra.Command {
	name := func(op api.Op, use, short, verb string) *cobra.Command {
		return e.yesFlag(&cobra.Command{Use: use + " NAME", Short: short, Args: cobra.ExactArgs(1),
			RunE: func(_ *cobra.Command, a []string) error {
				return e.write(op, api.NameParams{Name: a[0]}, fmt.Sprintf("%s service %s?", verb, a[0]))
			}})
	}
	var all bool
	list := &cobra.Command{Use: "list", Short: "list managed and registered services", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.ServiceListResult
			return e.call(api.OpServiceList, api.ServiceListParams{All: all}, &r, func() {
				e.renderServices(r.Services)
				if all {
					fmt.Fprintln(e.out)
					var rows [][]string
					for _, u := range r.Units {
						rows = append(rows, []string{u.Name, u.Class, u.ActiveState + "/" + u.SubState, u.FileState})
					}
					e.table("UNIT\tCLASS\tLIVE\tFILE", rows)
				}
			})
		}}
	list.Flags().BoolVar(&all, "all", false, "also list every systemd service unit with its class")

	statusCmd := &cobra.Command{Use: "status NAME", Short: "service record and live state", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var s api.ServiceInfo
			return e.call(api.OpServiceStatus, api.NameParams{Name: a[0]}, &s, func() {
				e.renderServices([]api.ServiceInfo{s})
				fmt.Fprintf(e.out, "target: %s  restarts: %d  unit file: %s\ndesired: %s\n", s.Target, s.NRestarts, s.FileState, desiredString(s.Desired))
				if len(s.Ports) > 0 || len(s.DependsOn) > 0 {
					fmt.Fprintf(e.out, "ports: %v  depends_on (not enforced): %s\n", s.Ports, strings.Join(s.DependsOn, ","))
				}
			})
		}}
	var lines int
	logs := &cobra.Command{Use: "logs NAME", Short: "recent journal lines (secrets redacted)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.LogsResult
			return e.call(api.OpServiceLogs, api.ServiceLogsParams{Name: a[0], Lines: lines}, &r, func() {
				for _, l := range r.Lines {
					fmt.Fprintln(e.out, l)
				}
			})
		}}
	logs.Flags().IntVarP(&lines, "lines", "n", 100, "number of lines")
	unit := &cobra.Command{Use: "unit NAME", Short: "full unit text (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.UnitTextResult
			return e.call(api.OpServiceUnit, api.NameParams{Name: a[0]}, &r, func() { fmt.Fprint(e.out, r.Text) })
		}}
	var ap api.ServiceAdoptParams
	adopt := e.yesFlag(&cobra.Command{Use: "adopt UNIT", Short: "take over an external unit (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			req := ap
			req.Unit = a[0]
			return e.write(api.OpServiceAdopt, req, fmt.Sprintf("adopt unit %s as %s?", a[0], ap.Name))
		}})
	adopt.Flags().StringVar(&ap.Name, "name", "", "service name")
	adopt.Flags().StringVar(&ap.Kind, "kind", "", "kind")
	var rp api.ServiceRegisterParams
	register := e.yesFlag(&cobra.Command{Use: "register NAME", Short: "record a service airctl only supervises (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			req := rp
			req.Name = a[0]
			return e.write(api.OpServiceRegister, req, fmt.Sprintf("register %s?", a[0]))
		}})
	rf := register.Flags()
	rf.StringVar(&rp.Kind, "kind", "", "kind")
	rf.StringVar(&rp.Backend, "backend", "", "systemd (default) | nohup (observe-only)")
	rf.StringVar(&rp.Unit, "unit", "", "existing unit name")
	rf.StringVar(&rp.Run.User, "run-user", "", "expected run-as user (checked, never changed)")
	rf.StringVar(&rp.Run.Group, "run-group", "", "expected run-as group")
	rf.IntSliceVar(&rp.Ports, "port", nil, "port the service must be listening on (repeatable; reported only)")
	rf.StringArrayVar(&rp.Paths, "monitor-path", nil, "absolute path attributed to the service (repeatable)")
	rf.StringArrayVar(&rp.Containers, "container", nil, "docker container (repeatable)")
	rf.StringArrayVar(&rp.ExternalDeps, "external-dep", nil, "external dependency path (repeatable)")
	rf.StringVar(&rp.Note, "note", "", "note")

	var ra api.ApproveRunAsParams
	raApprove := e.yesFlag(&cobra.Command{Use: "approve NAME", Short: "approve the contract's run-as identity (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			req := ra
			req.Name = a[0]
			return e.write(api.OpServiceRunAsApprove, req, fmt.Sprintf("approve %s to run as %s:%s?", a[0], ra.User, ra.Group))
		}})
	raApprove.Flags().StringVar(&ra.User, "user", "", "run-as user (must be the contract's)")
	raApprove.Flags().StringVar(&ra.Group, "group", "", "run-as group (must be the contract's)")
	raApprove.Flags().StringVar(&ra.Reason, "reason", "", "reason")
	var sb api.ApproveSandboxParams
	sbApprove := e.yesFlag(&cobra.Command{Use: "approve NAME", Short: "approve the contract's relaxed hardening (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			req := sb
			req.Name = a[0]
			return e.write(api.OpServiceSandboxApprove, req, fmt.Sprintf("approve relaxed hardening for %s?", a[0]))
		}})
	sbApprove.Flags().StringVar(&sb.Reason, "reason", "", "reason")

	builtin := &cobra.Command{Use: "list", Short: "airctl's own services (CTL service, gateway) and the commands that manage them", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.BuiltinListResult
			return e.call(api.OpServiceBuiltinList, api.Empty{}, &r, func() {
				var rows [][]string
				for _, b := range r.Services {
					rows = append(rows, []string{b.Name, b.Unit, b.ActiveState + "/" + b.SubState, fmt.Sprint(b.MainPID), b.Manage})
				}
				e.table("NAME\tUNIT\tSTATE\tPID\tMANAGE", rows)
			})
		}}

	return group("service", "managed services",
		group("builtin", "airctl's own services", builtin), e.serviceCreate(), e.serviceUpdate(), e.serviceShow(),
		name(api.OpServiceInstall, "install", "render, write, enable and start the unit", "install"),
		name(api.OpServiceStart, "start", "start the unit", "start"),
		name(api.OpServiceStop, "stop", "stop the unit", "stop"),
		name(api.OpServiceRestart, "restart", "restart the unit", "restart"),
		name(api.OpServiceEnable, "enable", "enable the unit", "enable"),
		name(api.OpServiceDisable, "disable", "disable the unit", "disable"),
		e.serviceUninstall(),
		name(api.OpServiceDelete, "delete", "delete the record (unit must be uninstalled; data kept)", "delete"),
		list, statusCmd, logs, unit,
		name(api.OpServiceBackup, "backup", "archive the service directory as the service user", "back up"),
		adopt,
		register,
		e.setDesired(),
		group("run-as", "run-as exceptions", raApprove, name(api.OpServiceRunAsRevoke, "revoke", "revoke the run-as exception", "revoke run-as for")),
		group("sandbox", "sandbox exceptions", sbApprove, name(api.OpServiceSandboxRevoke, "revoke", "revoke the sandbox exception", "revoke sandbox exception for")),
	)
}
