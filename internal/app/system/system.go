// Package system implements daemon-level use cases: health, the event
// stream, apt installs in transient units and the control-plane
// self-check.
package system

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/placement"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Contract declares the module to the composition root. It owns no
// table: health reads the other modules' provided queries.
var Contract = module.Contract{
	Module:   "system",
	Requires: []module.Name{"journal.stats", "audit.chain", "event.log", "notify.notifier", "owned.ledger"},
	Emits:    []string{"apt", "ctl"},
}

// OpStats counts journal operations.
type OpStats interface {
	Counts(ctx context.Context) (port.OpCounts, error)
}

// PlanLookup finds the operation a plan's idempotency key started.
type PlanLookup interface {
	ByKey(ctx context.Context, key string) (port.Operation, error)
}

// AuditChain verifies the audit chain.
type AuditChain interface {
	Verify(ctx context.Context) (api.AuditVerifyResult, error)
	PlanSeq(ctx context.Context, opID string) (int64, error)
}

// Module is the system use-case module.
type Module struct {
	Env      module.Env
	Journal  journal.Scope[struct{}]
	Units    spi.TransientRunner
	Packages spi.Packages
	Stats    OpStats
	Plans    PlanLookup
	Audit    AuditChain
	AptGet   string // /usr/bin/apt-get
	// Links are the TCP links' keys by name (api.LinkCTL, api.LinkRemote);
	// a link that is not configured is absent.
	Links map[string]spi.LinkKeys
	// CTL is the CTL service's unit.
	CTL CTLService
	// Settings are the daemon's configured settings (read at start).
	Settings api.DaemonSettings
	// Remote is the link CA's record of remote CLI certificates (nil: no
	// link CA).
	Remote RemoteCerts
	// SiteKeys makes the keys of ACME orders (app/plan.SiteCerts).
	SiteKeys SiteKeys
	// Placement places site certificates (app/placement; nil: placement
	// is not configured and system.cert.place / .prune are refused).
	Placement Placement
}

// Placement writes a certificate and its sealed key's plaintext to a
// target under the placement root and prunes what is no longer kept
// (app/placement.Placer).
type Placement interface {
	Place(ctx context.Context, target string, m placement.CertMaterial) (placement.Placed, error)
	Prune(ctx context.Context, keep []string) ([]string, error)
}

// SiteKeys makes an ACME order's key and returns its certificate request.
type SiteKeys interface {
	Keygen(name string, domains []string) (api.CertKeygenResult, error)
	Drop(handle string)
}

// RemoteCerts reads the link CA's remote CLI certificates (app/linkca).
type RemoteCerts interface {
	RemoteCerts() ([]api.RemoteCert, error)
	VerifyRemote(serial, commonName string) (string, error)
}

// Ops is the module's operation table. apt installs cannot be
// undone: a crashed install is committed if the package ended up
// installed and rolled back (nothing to undo) otherwise.
func (m *Module) Ops() []module.OpDef {
	return []module.OpDef{
		{Op: api.OpSystemHealth, Class: access.PublicRead, Effect: module.Read, Resource: module.NoResource, Handler: m.health},
		{Op: api.OpSystemDaemonSettings, Class: access.AdminOnly, Effect: module.Read, Resource: module.SystemResource, Handler: m.daemonSettings},
		{Op: api.OpSystemLinkStatus, Class: access.AdminOnly, Effect: module.Read, Resource: module.SystemResource, Handler: m.linkStatus},
		{Op: api.OpSystemLinkRotate, Class: access.AdminOnly, Effect: module.Journaled, Resource: module.SystemResource, Handler: m.linkRotate,
			Recover: journal.Recoverer{Verify: func(ctx context.Context, op port.Operation) (bool, journal.Change, error) {
				// a rotation cannot be undone: it happened if the file holds a
				// newer version than the one the operation started from
				// (subject "<link>:v<from>")
				name, ver, _ := strings.Cut(op.Subject, ":")
				var from int
				_, err := fmt.Sscanf(ver, "v%d", &from)
				k, ok := m.Links[name]
				if err != nil || !ok {
					return false, journal.Change{}, err
				}
				v, err := k.FileVersion()
				return err == nil && v > from, journal.Change{}, err
			}}},
		// the receipt commits before the restart, which follows the reply
		// (a crash before the commit rolls back: nothing was restarted)
		{Op: api.OpSystemCTLRestart, Class: access.AdminOnly, Effect: module.Journaled, Resource: module.SystemResource, Handler: m.ctlRestart,
			Recover: journal.Recoverer{}},
		// a master key rotation and its promotion roll back whole (the
		// undo restores the key files and the drop-in, then reloads); the
		// CTL service restarts only after the commit
		{Op: api.OpSystemCTLRekey, Class: access.AdminOnly, Effect: module.Journaled, Resource: module.SystemResource, Handler: m.ctlRekey,
			Recover: journal.Recoverer{}},
		{Op: api.OpSystemCTLRekeyPromote, Class: access.LinkOnly, Effect: module.Journaled, Resource: module.SystemResource, Handler: m.ctlRekeyPromote,
			Recover: journal.Recoverer{}},
		{Op: api.OpSystemRemoteCerts, Class: access.LinkOnly, Effect: module.Read, Resource: module.SystemResource, Handler: m.remoteCerts},
		{Op: api.OpSystemCertKeygen, Class: access.LinkOnly, Effect: module.Read, Resource: module.SystemResource, Handler: m.certKeygen},
		{Op: api.OpSystemCertPlace, Class: access.LinkOnly, Effect: module.Journaled, Resource: module.SystemResource, Handler: m.certPlace, Recover: placedRecoverer},
		{Op: api.OpSystemCertPrune, Class: access.LinkOnly, Effect: module.Journaled, Resource: module.SystemResource, Handler: m.certPrune, Recover: placedRecoverer},
		{Op: api.OpSystemRemoteVerify, Class: access.LinkOnly, Effect: module.Read, Resource: module.SystemResource, Handler: m.remoteVerify},
		{Op: api.OpPlanQuery, Class: access.AdminOnly, Effect: module.Read, Resource: module.SystemResource, Handler: m.planQuery},
		{Op: api.OpAptInstall, Class: access.AdminOnly, Effect: module.Journaled, Resource: module.SystemResource, Handler: m.apt,
			Recover: journal.Recoverer{Verify: func(ctx context.Context, op port.Operation) (bool, journal.Change, error) {
				ok, err := m.Packages.Installed(ctx, op.Subject)
				return err == nil && ok, journal.Change{}, err
			}}},
	}
}

// planQuery answers what became of a plan: the CTL service asks after a
// restart, for a plan it sent but never saw the reply of.
func (m *Module) planQuery(c *module.Call) (any, error) {
	p := c.Params.(*api.PlanQueryParams)
	if !api.ValidKey(p.Key) {
		return nil, fault.New(fault.Invalid, "bad idempotency key")
	}
	op, err := m.Plans.ByKey(c.Ctx, p.Key)
	if err != nil {
		return nil, err
	}
	seq, err := m.Audit.PlanSeq(c.Ctx, op.ID)
	if err != nil {
		return nil, err
	}
	return api.PlanStatus{Key: op.Key, OpID: op.ID, State: op.State, Error: op.Error, ExecSeq: seq}, nil
}

func (m *Module) health(c *module.Call) (any, error) {
	counts, err := m.Stats.Counts(c.Ctx)
	if err != nil {
		return nil, err
	}
	chain, err := m.Audit.Verify(c.Ctx)
	if err != nil {
		return nil, err
	}
	res := api.HealthResult{Operations: counts.Total, Failed: counts.RolledBack, Unfinished: counts.Unfinished,
		AuditRecords: chain.Records, AuditChain: "ok"}
	if !chain.OK {
		res.AuditChain = fmt.Sprintf("broken at seq %d", chain.BadSeq)
	}
	return res, nil
}

func (m *Module) apt(c *module.Call) (any, error) {
	pkg := c.Params.(*api.AptInstallParams).Package
	if err := validate.Package(pkg); err != nil {
		return nil, err
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpAptInstall), pkg, c.Subject.UID, nil, nil)
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	fail := func(err error) (any, error) { return nil, op.Abort(c.Ctx, err) }
	if err := op.Prepared(c.Ctx); err != nil {
		return fail(err)
	}
	unit := "airctl-apt-" + strings.ReplaceAll(strings.ToLower(op.ID()), "t", "-") + ".service"
	argv := []string{m.AptGet, "install", "-y", "--no-install-recommends", "--", pkg}
	res, code, err := m.Units.RunTransient(c.Ctx, unit, argv, []string{"DEBIAN_FRONTEND=noninteractive", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"})
	if err != nil {
		return fail(fault.New(fault.Exec, "apt-get install %s failed (job %s, exit %d); see journalctl -u %s", pkg, res, code, unit))
	}
	if err := op.Applied(c.Ctx); err != nil {
		return fail(err)
	}
	if err := op.Commit(c.Ctx); err != nil {
		return fail(err)
	}
	m.Env.Events.Publish(c.Ctx, api.EventAptInstalled, pkg, unit)
	return api.OpResult{OpID: op.ID(), Message: "package " + pkg + " installed (unit " + unit + ")"}, nil
}

// SelfCheck verifies the control plane before the daemon serves (C6):
// the executable and configuration are sealed, the root keeps its sticky
// bit, and the state directory and database are root-only.
func SelfCheck(files spi.Files, l layout.Layout, executable, config string) error {
	for _, p := range []string{executable, config} {
		if err := files.AssertSealedChain(p); err != nil {
			return fmt.Errorf("control plane not sealed: %w", err)
		}
	}
	fi, err := files.Stat(l.Root)
	if err != nil {
		return err
	}
	if fi.UID != 0 || fi.Mode&0o1000 == 0 || fi.Mode&0o002 != 0 {
		return fmt.Errorf("root %s must be root-owned, sticky and not world-writable (mode %o uid %d)", l.Root, fi.Mode, fi.UID)
	}
	for _, p := range []string{l.System(), l.State()} {
		if err := files.AssertSealedChain(p); err != nil {
			return fmt.Errorf("control plane not sealed: %w", err)
		}
	}
	st, err := files.Stat(l.State())
	if err != nil {
		return err
	}
	if st.Mode&0o077 != 0 {
		return fmt.Errorf("state directory %s must be 0700 (mode %o)", l.State(), st.Mode)
	}
	db, err := files.Stat(l.DB())
	if err == nil && (db.UID != 0 || db.Mode&0o077 != 0) {
		return fmt.Errorf("database %s must be root 0600 (mode %o uid %d)", l.DB(), db.Mode, db.UID)
	}
	return nil
}

// linkKeys is the named link's key: ctl (web.link mode tcp) or remote
// (remote_cli). Both links share this one status and rotation path.
func (m *Module) linkKeys(name string) (spi.LinkKeys, error) {
	if name != api.LinkCTL && name != api.LinkRemote {
		return nil, fault.New(fault.Invalid, "unknown link %q (ctl or remote)", name)
	}
	k, ok := m.Links[name]
	if !ok {
		return nil, fault.New(fault.Unsupported, "link %s is not configured (ctl: web.link mode tcp; remote: remote_cli)", name)
	}
	return k, nil
}

func (m *Module) linkStatus(c *module.Call) (any, error) {
	k, err := m.linkKeys(c.Params.(*api.LinkParams).Link)
	if err != nil {
		return nil, err
	}
	st := k.Status()
	res := api.LinkStatusResult{Current: st.Current, Previous: st.Previous, PreviousUntil: st.PreviousUntil, Reloads: []api.LinkReload{}}
	for _, r := range st.Reloads {
		res.Reloads = append(res.Reloads, api.LinkReload{At: r.At, Version: r.Version, Error: r.Err})
	}
	return res, nil
}

// linkRotate writes the next key version; both ends hot-reload it and the
// previous version stays valid for the grace period, so no connection and
// no restart is involved.
func (m *Module) linkRotate(c *module.Call) (any, error) {
	name := c.Params.(*api.LinkParams).Link
	k, err := m.linkKeys(name)
	if err != nil {
		return nil, err
	}
	from, err := k.FileVersion()
	if err != nil {
		return nil, err
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpSystemLinkRotate), fmt.Sprintf("%s:v%d", name, from), c.Subject.UID, map[string]any{"link": name, "from": from}, nil)
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	fail := func(err error) (any, error) { return nil, op.Abort(c.Ctx, err) }
	if err := op.Prepared(c.Ctx); err != nil {
		return fail(err)
	}
	v, err := k.Rotate()
	if err != nil {
		return fail(err)
	}
	if err := op.Applied(c.Ctx); err != nil {
		return fail(err)
	}
	if err := op.Commit(c.Ctx); err != nil {
		return fail(err)
	}
	return api.LinkRotateResult{OpID: op.ID(), Version: v}, nil
}

// daemonSettings is the daemon's part of the System section: only the
// CTL service's link and local root ask, never an account the CTL
// service forwards.
func (m *Module) daemonSettings(c *module.Call) (any, error) {
	if u := c.Subject.User; u != access.Root && u != access.CTLService {
		return nil, fault.New(fault.Denied, "only the CTL service and local root read the daemon's settings")
	}
	res := api.DaemonSettingsResult{Daemon: m.Settings, Links: []api.LinkSummary{}}
	for _, name := range []string{api.LinkCTL, api.LinkRemote} {
		if k, ok := m.Links[name]; ok {
			st := k.Status()
			res.Links = append(res.Links, api.LinkSummary{Link: name, Current: st.Current, Previous: st.Previous})
		}
	}
	return res, nil
}

func (m *Module) remote() (RemoteCerts, error) {
	if m.Remote == nil {
		return nil, fault.New(fault.Unsupported, "no link CA: the remote CLI entry is not mutual_tls (remote_cli.trust)")
	}
	return m.Remote, nil
}

// remoteCerts is the record of remote CLI certificates (the CTL service's
// cert module reads it).
func (m *Module) remoteCerts(*module.Call) (any, error) {
	r, err := m.remote()
	if err != nil {
		return nil, err
	}
	certs, err := r.RemoteCerts()
	return api.RemoteCertsResult{Certs: certs}, err
}

// remoteVerify admits a presented remote CLI certificate (the CTL
// service's remote entry asks for every connection).
func (m *Module) remoteVerify(c *module.Call) (any, error) {
	r, err := m.remote()
	if err != nil {
		return nil, err
	}
	p := c.Params.(*api.RemoteVerifyParams)
	name, err := r.VerifyRemote(p.Serial, p.CommonName)
	return api.RemoteVerifyResult{Name: name}, err
}

// placedRecoverer decides a placement or a prune a crash left open: each
// file it writes or removes is replaced or unlinked whole (written as
// .tmp, synced, renamed), so there is nothing to undo; one that got as far
// as applied did its work and commits, one before it rolls back (it may
// have replaced a file with the same content or left a .tmp, which the
// next placement or prune clears).
var placedRecoverer = journal.Recoverer{Verify: func(_ context.Context, op port.Operation) (bool, journal.Change, error) {
	return op.State == string(journal.Applied), journal.Change{}, nil
}}

// certPlace places a site certificate for the CTL service: the chain and
// the plaintext of the sealed key it certifies, under the placement root.
// The journal records the target and the fingerprints only.
func (m *Module) certPlace(c *module.Call) (any, error) {
	if m.Placement == nil {
		return nil, fault.New(fault.Unsupported, "placement is not configured (placement section of the daemon configuration)")
	}
	p := c.Params.(*api.CertPlaceParams)
	op, err := m.Journal.Begin(c.Ctx, string(api.OpSystemCertPlace), p.Target, c.Subject.UID,
		map[string]string{"target": p.Target, "cert": p.Key.Cert, "key": p.Key.Fingerprint}, nil)
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	if err := op.Prepared(c.Ctx); err != nil {
		return nil, err
	}
	got, err := m.Placement.Place(c.Ctx, p.Target, placement.CertMaterial{Chain: []byte(p.Chain), Key: placement.SealedKeyRef{Cert: p.Key.Cert, Fingerprint: p.Key.Fingerprint}})
	if err != nil {
		return nil, op.Abort(c.Ctx, err)
	}
	if err := errors.Join(op.Applied(c.Ctx), op.Commit(c.Ctx)); err != nil {
		return nil, err
	}
	return api.CertPlaceResult{Chain: got.Chain, Key: got.Key, Fingerprint: got.Fingerprint}, nil
}

// certPrune removes the placed files whose target is not kept.
func (m *Module) certPrune(c *module.Call) (any, error) {
	if m.Placement == nil {
		return nil, fault.New(fault.Unsupported, "placement is not configured (placement section of the daemon configuration)")
	}
	p := c.Params.(*api.CertPruneParams)
	op, err := m.Journal.Begin(c.Ctx, string(api.OpSystemCertPrune), "placement", c.Subject.UID, map[string][]string{"keep": p.Keep}, nil)
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	if err := op.Prepared(c.Ctx); err != nil {
		return nil, err
	}
	removed, err := m.Placement.Prune(c.Ctx, p.Keep)
	if err != nil {
		return nil, op.Abort(c.Ctx, err)
	}
	if err := errors.Join(op.Applied(c.Ctx), op.Commit(c.Ctx)); err != nil {
		return nil, err
	}
	return api.CertPruneResult{Removed: append([]string{}, removed...)}, nil
}

// certKeygen makes an ACME order's key (memory only) and returns its
// certificate request (the CTL service's cert module).
func (m *Module) certKeygen(c *module.Call) (any, error) {
	p := c.Params.(*api.CertKeygenParams)
	k, err := m.SiteKeys.Keygen(p.Name, p.Domains)
	if err != nil {
		return nil, err
	}
	// journaled though it changes no file: the name and the public
	// fingerprint only (never the handle or the key)
	op, err := m.Journal.Begin(c.Ctx, string(api.OpSystemCertKeygen), p.Name, c.Subject.UID, map[string]string{"name": p.Name, "fingerprint": k.Fingerprint}, nil)
	if err == nil {
		c.OpID = op.ID()
		err = errors.Join(op.Prepared(c.Ctx), op.Applied(c.Ctx), op.Commit(c.Ctx))
	}
	if err != nil {
		m.SiteKeys.Drop(k.Handle)
		return nil, err
	}
	return k, nil
}
