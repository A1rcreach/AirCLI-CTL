package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/user"
	"strconv"
	"time"

	acmeclient "github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/acme"

	ctlaudit "github.com/A1rcreach/AirCLI-CTL/internal/control/app/audit"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/caddy"

	dgw "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/gateway"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/channel/email"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/keyring"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/argon2id"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/masterkey"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/signkey"
	ctlsqlite "github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/sqlite"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/identity"
	ctlwiring "github.com/A1rcreach/AirCLI-CTL/internal/control/app/wiring"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	ctlserver "github.com/A1rcreach/AirCLI-CTL/internal/control/server"
	"github.com/A1rcreach/AirCLI-CTL/internal/host/passwd"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
)

// hostDirectory looks up host accounts for the identity module (binding
// an account; never used to authenticate).
type hostDirectory struct{ sys *passwd.System }

func (h hostDirectory) User(name string) (port.HostUser, error) {
	u, err := h.sys.User(name)
	return port.HostUser{Name: u.Name, UID: u.UID}, err
}

// loadMasterKeys loads the master key from the unit's credentials
// (LoadCredentialEncrypted=), without which the service refuses to
// start, and during a rotation the next key (nil outside one).
func loadMasterKeys() (cur, next *masterkey.Key, err error) {
	gen := ids.Random{Clock: clock.System{}}
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	if cur, err = masterkey.Load(dir, api.CTLMasterKey, gen); err != nil {
		return nil, nil, err
	}
	if next, err = masterkey.LoadNext(dir, api.CTLMasterKeyNext, gen); err != nil {
		return nil, nil, err
	}
	return cur, next, nil
}

// assembleControl builds the control plane over ctl.db and the daemon
// link. During a rotation (next) the records are resealed under the next
// key first, and promote reports that the daemon must still make it
// current.
func assembleControl(ctx context.Context, cfg ctlserver.Config, db *ctlsqlite.DB, cur, next *masterkey.Key, daemon *ctlserver.Daemon, log *slog.Logger) (ctl *ctlwiring.App, promote bool, err error) {
	gen := ids.Random{Clock: clock.System{}}
	keys := &identity.MasterKeys{Store: ctlwiring.View(db, ctlwiring.SealedRepo), IDs: gen, Current: cur,
		Audit: &ctlaudit.Log{Store: ctlwiring.View(db, ctlwiring.AuditRepo), Clock: clock.System{}}}
	if next != nil {
		keys.Next = next
	}
	key, promote, err := keys.Open(ctx)
	if err != nil {
		return nil, false, err
	}
	chans, err := channels(cfg.NotifyChannels)
	if err != nil {
		return nil, false, err
	}
	webTTL, remoteTTL := cfg.SessionTTLs()
	// the login decoy hash is made here, with the rest of the start, so
	// that no login pays for it
	passwords := argon2id.New(gen)
	decoy, err := passwords.Hash("airctl login decoy " + gen.Token())
	if err != nil {
		return nil, false, err
	}
	var acme port.ACME
	var acmeDir string
	var acmeContact []string
	if cfg.ACME != nil {
		acme, acmeDir, acmeContact = acmeclient.Client{}, cfg.ACME.Directory, cfg.ACME.Contact
	}
	ctl, err = ctlwiring.Build(ctlwiring.Deps{Store: db, Clock: clock.System{}, IDs: gen, Passwords: passwords, LoginDecoy: decoy, Sealer: key,
		KeyGen: signkey.Generator{}, Hosts: hostDirectory{&passwd.System{}}, Daemon: daemon, Channels: chans, Log: log,
		Console: console(cfg.Listen), Gateway: &caddy.Runtime{Admin: cfg.GatewayAdmin(), TLSAddr: cfg.GatewayTLS()}, ServiceUser: serviceUser(), ACME: acme, ACMEDirectory: acmeDir, ACMEContact: acmeContact, ServiceUID: uint32(os.Getuid()), Sessions: identity.Sessions{TTL: webTTL, RemoteTTL: remoteTTL}, OIDCIssuer: cfg.OIDCIssuer,
		CTL: api.CTLSettings{Configured: true, SessionTTLSeconds: cfg.SessionTTL, ReadOnly: cfg.ReadOnly != nil && *cfg.ReadOnly,
			LinkMode: cfg.Daemon.Mode, OIDCIssuer: cfg.OIDCIssuer, RemoteCLIListen: remoteListen(cfg), RemoteCLISessionTTL: int(remoteTTL / time.Second)}})
	return ctl, promote, err
}

// channels builds the enabled notification channels.
func channels(names []string) ([]port.NotifyChannel, error) {
	var out []port.NotifyChannel
	for _, n := range names {
		switch n {
		case email.Channel{}.ID():
			return nil, fmt.Errorf("notify channel %q: email channel not implemented", n)
		default:
			return nil, fmt.Errorf("notify channel %q: unknown", n)
		}
	}
	return out, nil
}

// remoteListen is the remote CLI entry's listener ("" without one).
func remoteListen(cfg ctlserver.Config) string {
	if cfg.RemoteCLI == nil {
		return ""
	}
	return cfg.RemoteCLI.Listen
}

// serveRemote runs the remote CLI entry when remote_cli is configured:
// shared_secret, its link key root:<this service's group>, at most 0640,
// hot-reloaded, on loopback; mutual_tls, its server bundle (the daemon's
// link CA issues and renews it) on any address, every client certificate
// checked by the daemon.
func serveRemote(ctx context.Context, cfg ctlserver.Config, ctl *ctlwiring.App, daemon *ctlserver.Daemon, log *slog.Logger) error {
	if cfg.RemoteCLI == nil {
		return nil
	}
	var adm ctlserver.RemoteAdmission
	if cfg.RemoteCLI.Trust == ctlserver.TrustMutualTLS {
		adm = ctlserver.TLSAdmission{Bundle: cfg.RemoteCLI.CertFile, Verify: daemon.VerifyRemote, Now: clock.System{}.Now}
	} else {
		ring, err := keyring.Open(cfg.RemoteCLI.KeyFile, keyring.Policy{UID: 0, GID: int64(os.Getgid()), Mode: 0o640}, clock.System{}.Now)
		if err != nil {
			return fmt.Errorf("remote_cli.key_file: %w", err)
		}
		if err := ring.Watch(ctx, func(err error) {
			if err != nil {
				log.Error("remote cli key reload", "err", err)
				return
			}
			log.Info("remote cli key reloaded")
		}); err != nil {
			return err
		}
		adm = ctlserver.HelloAdmission{Keys: ring, Now: clock.System{}.Now}
	}
	l, err := ctlserver.ListenRemote(cfg.RemoteCLI.Listen, adm)
	if err != nil {
		return err
	}
	go func() { <-ctx.Done(); _ = l.Close() }()
	r := &ctlserver.Remote{Admission: adm, Bearer: ctl.Identity.Bearer, Dispatch: ctl.Dispatcher.Dispatch,
		NewID: ids.Random{Clock: clock.System{}}.New, Log: log}
	go func() {
		if err := r.Serve(ctx, l); err != nil {
			log.Error("remote cli entry", "err", err)
		}
	}()
	return nil
}

// console is where the gateway's console route reaches this service: its
// own HTTP listener.
func console(l ctlserver.ListenConfig) dgw.Console {
	if l.Mode == ctlserver.ModeTCP {
		return dgw.Console{Addr: l.Addr}
	}
	return dgw.Console{Socket: l.Path}
}

// serviceUser is the name of the account this service runs as ("" when
// the user database does not know it: gateway install then refuses).
func serviceUser() string {
	u, err := user.LookupId(strconv.Itoa(os.Getuid()))
	if err != nil {
		return ""
	}
	return u.Username
}
