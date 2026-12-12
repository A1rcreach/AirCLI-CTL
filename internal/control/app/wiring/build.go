package wiring

import (
	"fmt"
	"log/slog"
	"sort"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/authz"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/dispatch"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/feed"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/identity"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/settings"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// Daemon is everything the control plane asks the daemon over the link.
type Daemon interface {
	dispatch.Daemon
	settings.Daemon
	feed.Source
	policy.Classes
}

// Deps are the adapters and settings the control plane runs on.
type Deps struct {
	Store     port.Store
	Clock     port.Clock
	IDs       port.IDs
	Passwords port.Passwords
	// Sealer seals the OIDC signing keys (the master key).
	Sealer   identity.Sealer
	KeyGen   port.SigningKeys
	Hosts    port.Directory
	Daemon   Daemon
	Channels []port.NotifyChannel
	Log      *slog.Logger
	// ServiceUID is the CTL service's own uid (never bound to an account).
	ServiceUID uint32
	Sessions   identity.Sessions
	OIDCIssuer string
	// CTL is the CTL service's configured part of the System section;
	// its ReadOnly refuses every write over the web.
	CTL api.CTLSettings
}

// App is the assembled control plane.
type App struct {
	Dispatcher *dispatch.Dispatcher
	Identity   *identity.Module
	Notify     *notify.Module
	Feed       *feed.Reader
	// Audit is the control plane's audit chain.
	Audit *audit.Log
}

// Build assembles the control plane (the composition root of its use
// cases; the CTL service's main and the test worlds both call it).
func Build(d Deps) (*App, error) {
	env := module.Env{Clock: d.Clock, IDs: d.IDs}
	pol := &policy.Module{Env: env, Store: View(d.Store, func(tx port.Tx) policy.Repo { return tx }), Classes: d.Daemon}
	set := &settings.Module{Env: env, Store: View(d.Store, func(tx port.Tx) settings.Repo { return tx }),
		Configured: api.SystemSettingsResult{CTL: d.CTL}, Daemon: d.Daemon}
	inbox := &notify.Inbox{Store: View(d.Store, func(tx port.Tx) notify.Repo { return tx })}
	id := &identity.Module{Env: env, Store: View(d.Store, func(tx port.Tx) identity.Repo { return tx }),
		Hosts: d.Hosts, Passwords: d.Passwords, Inbox: inbox, Roles: pol, Settings: set,
		Sessions: d.Sessions, ServiceUID: d.ServiceUID, OIDC: identity.OIDC{Issuer: d.OIDCIssuer}, Sealer: d.Sealer, KeyGen: d.KeyGen}
	note := &notify.Module{Env: env, Store: View(d.Store, func(tx port.Tx) notify.Repo { return tx }), Members: id, Channels: d.Channels, Log: d.Log}
	az := &authz.Policy{Store: View(d.Store, func(tx port.Tx) port.PolicyRepo { return tx })}
	log := &audit.Log{Store: View(d.Store, AuditRepo), Clock: d.Clock}
	disp := &dispatch.Dispatcher{Authz: az, Audit: log,
		Daemon: d.Daemon, WebReadOnly: d.CTL.ReadOnly}
	ops, err := Ops(id, pol, set, note, &dispatch.ExplainModule{D: disp, Explain: az, Lookup: id.Lookup}, &audit.Module{Log: log})
	if err != nil {
		return nil, err
	}
	if err := complete(ops); err != nil {
		return nil, err
	}
	disp.Ops = ops
	rd := &feed.Reader{Source: d.Daemon, Store: View(d.Store, func(tx port.Tx) port.CursorRepo { return tx }), Notify: note, Accounts: id,
		Clock: d.Clock, Log: d.Log}
	return &App{Dispatcher: disp, Identity: id, Notify: note, Feed: rd, Audit: log}, nil
}

// complete checks the control plane defines exactly the operations it
// owns (api.Op.Control).
func complete(ops map[api.Op]module.OpDef) error {
	var problems []string
	for op := range api.Ops {
		if _, ok := ops[op]; op.Control() && !ok {
			problems = append(problems, "no definition: "+string(op))
		}
	}
	for op := range ops {
		if !op.Control() {
			problems = append(problems, "daemon op defined in the control plane: "+string(op))
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return fmt.Errorf("control-plane operation table: %s", strings.Join(problems, "; "))
	}
	return nil
}
