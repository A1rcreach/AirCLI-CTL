package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	acmeclient "github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/acme"

	ctlaudit "github.com/A1rcreach/AirCLI-CTL/internal/control/app/audit"

	dgw "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/gateway"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/slack"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/smtp"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/telegram"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/webhook"
	dnotify "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/argon2id"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/backupfmt"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/masterkey"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/signkey"
	ctlsqlite "github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/sqlite"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/identity"
	jitapp "github.com/A1rcreach/AirCLI-CTL/internal/control/app/jit"
	ctlwiring "github.com/A1rcreach/AirCLI-CTL/internal/control/app/wiring"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	ctlserver "github.com/A1rcreach/AirCLI-CTL/internal/control/server"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
)

// hostDirectory looks up host accounts for the identity module (binding
// an account; never used to authenticate). Lookup goes through this
// node's daemon.
type hostDirectory struct{ daemon *ctlserver.Daemon }

func (h hostDirectory) User(name string) (port.HostUser, error) {
	if h.daemon == nil {
		return port.HostUser{}, fmt.Errorf("host agent unavailable")
	}
	acc, err := h.daemon.Accounts(context.Background())
	if err != nil {
		return port.HostUser{}, err
	}
	for _, u := range acc.Users {
		if u.Name == name {
			return port.HostUser{Name: u.Name, UID: u.UID}, nil
		}
	}
	return port.HostUser{}, fmt.Errorf("host account %s does not exist", name)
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

// assembleControl builds the control plane over ctl.db and the host agent
// link. During a rotation (next) the records are resealed under the next
// key first, and promote reports that the host agent must still make it
// current.
func assembleControl(ctx context.Context, cfg ctlserver.Config, db *ctlsqlite.DB, cur, next *masterkey.Key, daemon *ctlserver.Daemon, gw *gatewayChild, log *slog.Logger) (ctl *ctlwiring.App, promote bool, err error) {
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
	senders := map[dnotify.ChannelKind]port.ChannelSender{
		dnotify.ChannelWebhook:  webhook.New(),
		dnotify.ChannelSlack:    slack.New(),
		dnotify.ChannelTelegram: telegram.New(),
		dnotify.ChannelSMTP:     smtp.New(),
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
		var dns01 port.DNS01Provider
		if cfg.ACME.DNS01Endpoint != "" {
			dns01 = &acmeclient.WebhookDNS01{Endpoint: cfg.ACME.DNS01Endpoint, Token: cfg.ACME.DNS01Token}
		}
		acme, acmeDir, acmeContact = acmeclient.Client{DNS01: dns01}, cfg.ACME.Directory, cfg.ACME.Contact
	}
	var gateway port.Gateway
	var process port.GatewayProcess
	if gw != nil {
		gateway, process = gw.runtime, gw.process
	}
	ctl, err = ctlwiring.Build(ctlwiring.Deps{Store: db, Clock: clock.System{}, IDs: gen, Passwords: passwords, LoginDecoy: decoy, Sealer: key,
		KeyGen: signkey.Generator{}, Hosts: hostDirectory{daemon}, Daemon: daemon, ChannelSenders: senders, Log: log,
		Console: console(cfg.Listen), Gateway: gateway, GatewayProcess: process, ACME: acme, ACMEDirectory: acmeDir, ACMEContact: acmeContact, ServiceUID: uint32(os.Getuid()), Sessions: identity.Sessions{TTL: webTTL, RemoteTTL: remoteTTL}, OIDCIssuer: cfg.OIDCIssuer,
		RunHostMetrics: daemon.StreamHostTelemetry, SampleTop: daemon.TopProcesses,
		BackupBlobs:     newBackupBlobStoreFactory(clock.System{}, gen),
		BackupCodec:     &backupfmt.Codec{IDs: gen},
		RecoveryCodec:   &backupfmt.RecoveryCodec{IDs: gen},
		HubSnapshotter:  ctlHubSnapshotter{db: db, dbPath: installLayout().ControlDB(), cfgPath: installLayout().CTLServiceConfig(), tmpDir: filepath.Join(filepath.Dir(installLayout().ControlDB()), "backup-tmp")},
		BackupTempDir:   filepath.Join(filepath.Dir(installLayout().ControlDB()), "backup-tmp"),
		MasterKeyReader: credDirMasterKeyReader{dir: os.Getenv("CREDENTIALS_DIRECTORY"), ids: gen},
		CTL: api.ControlSettings{Configured: true, SessionTTLSeconds: cfg.SessionTTL, ReadOnly: cfg.ReadOnly != nil && *cfg.ReadOnly,
			ChannelMode: cfg.Agent.Mode, OIDCIssuer: cfg.OIDCIssuer, RemoteCLIListen: remoteListen(cfg), RemoteCLISessionTTL: int(remoteTTL / time.Second)}})
	return ctl, promote, err
}

// remoteListen is the remote CLI entry's listener ("" without one).
func remoteListen(cfg ctlserver.Config) string {
	if cfg.RemoteCLI == nil {
		return ""
	}
	return cfg.RemoteCLI.Listen
}

// serveRemote runs the remote CLI entry when remote_cli is configured: its
// server bundle (the host agent's link CA issues and renews it) on any
// address, every client certificate checked by the host agent.
func serveRemote(ctx context.Context, cfg ctlserver.Config, ctl *ctlwiring.App, daemon *ctlserver.Daemon, bg *sync.WaitGroup, log *slog.Logger) error {
	if cfg.RemoteCLI == nil {
		return nil
	}
	adm := ctlserver.TLSAdmission{Bundle: cfg.RemoteCLI.CertFile, Verify: daemon.VerifyRemote, Now: clock.System{}.Now}
	l, err := net.Listen("tcp", cfg.RemoteCLI.Listen)
	if err != nil {
		return err
	}
	go func() { <-ctx.Done(); _ = l.Close() }()
	var sessions ctlserver.SessionLifecycle
	if ctl.JIT != nil {
		sessions = jitapp.Bridge{Module: ctl.JIT, Live: ctl.JIT.Live, Stopping: func() bool { return ctx.Err() != nil }}
	}
	r := &ctlserver.Remote{Admission: adm, Bearer: ctl.Identity.Bearer, Dispatch: ctl.Dispatcher.Dispatch,
		NewID: ids.Random{Clock: clock.System{}}.New, Sessions: sessions, Log: log}
	bg.Add(1)
	go func() {
		defer bg.Done()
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
