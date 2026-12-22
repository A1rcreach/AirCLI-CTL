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
	Emits:    []string{"apt", "control"},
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

// ChannelCert is a TCP link's certificate as the module reports it: its
// generation counts the certificates the link CA has issued the link
// (implemented by app/linkca).
type ChannelCert interface {
	Generation() int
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
	// Links are the TCP links' certificates by name (api.ChannelCTL, api.ChannelRemote);
	// a link that is not configured is absent.
	Links map[string]ChannelCert
	// CTL is the control service's unit.
	CTL CTLService
	// Settings are the host agent's configured settings (read at start).
	Settings api.AgentSettings
	// LinkCA is the link CA's record and remote admission check (nil: no
	// link CA).
	LinkCA LinkCA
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

// LinkCA reads the link CA's certificates and checks a presented remote
// CLI certificate (app/linkca).
type LinkCA interface {
	ChannelCerts() ([]api.ChannelCert, error)
	VerifyRemote(serial, commonName string) (string, error)
}

// Ops is the module's operation table. apt installs cannot be
// undone: a crashed install is committed if the package ended up
// installed and rolled back (nothing to undo) otherwise.
func (m *Module) Ops() []module.OpDef {
	return []module.OpDef{
		{Op: api.OpSystemHealth, Class: access.RoleRead, Effect: module.Read, Resource: module.NoResource, Handler: m.health},
		{Op: api.OpSystemAgentSettings, Class: access.AdminOnly, Effect: module.Read, Resource: module.SystemResource, Handler: m.daemonSettings},
		// the receipt commits before the restart, which follows the reply
		// (a crash before the commit rolls back: nothing was restarted)
		{Op: api.OpSystemControlRestart, Class: access.AdminOnly, Effect: module.Journaled, Resource: module.SystemResource, Handler: m.ctlRestart,
			Recover: journal.Recoverer{}},
		// a master key rotation and its promotion roll back whole (the
		// undo restores the key files and the drop-in, then reloads); the
		// control service restarts only after the commit
		{Op: api.OpSystemControlRekey, Class: access.AdminOnly, Effect: module.Journaled, Resource: module.SystemResource, Handler: m.ctlRekey,
			Recover: journal.Recoverer{}},
		{Op: api.OpSystemControlRekeyPromote, Class: access.Internal, Effect: module.Journaled, Resource: module.SystemResource, Handler: m.ctlRekeyPromote,
			Recover: journal.Recoverer{}},
		{Op: api.OpSystemChannelCerts, Class: access.Internal, Effect: module.Read, Resource: module.SystemResource, Handler: m.channelCerts},
		{Op: api.OpSystemCertKeygen, Class: access.Internal, Effect: module.Read, Resource: module.SystemResource, Handler: m.certKeygen},
		{Op: api.OpSystemCertPlace, Class: access.Internal, Effect: module.Journaled, Resource: module.SystemResource, Handler: m.certPlace, Recover: placedRecoverer},
		{Op: api.OpSystemCertPrune, Class: access.Internal, Effect: module.Journaled, Resource: module.SystemResource, Handler: m.certPrune, Recover: placedRecoverer},
		{Op: api.OpSystemRemoteVerify, Class: access.Internal, Effect: module.Read, Resource: module.SystemResource, Handler: m.remoteVerify},
		{Op: api.OpPlanQuery, Class: access.AdminOnly, Effect: module.Read, Resource: module.SystemResource, Handler: m.planQuery},
		{Op: api.OpAptInstall, Class: access.AdminOnly, Effect: module.Journaled, Resource: module.SystemResource, Handler: m.apt,
			Recover: journal.Recoverer{Verify: func(ctx context.Context, op port.Operation) (bool, journal.Change, error) {
				ok, err := m.Packages.Installed(ctx, op.Subject)
				return err == nil && ok, journal.Change{}, err
			}}},
	}
}

// planQuery answers what became of a plan: the control service asks after a
// restart, for a plan it sent but never saw the reply of.
func (m *Module) planQuery(c *module.Call) (any, error) {
	p := c.Params.(*api.PlanQueryParams)
	if !api.ValidKey(p.Key) {
		return nil, fault.User(fault.Invalid, "err.detail.host.bad_idempotency_key", nil, "bad idempotency key")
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
	res := api.HealthResult{Operations: counts.Total, Failed: counts.RolledBack + counts.RollbackFailed, RollbackFailed: counts.RollbackFailed, Unfinished: counts.Unfinished,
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
		return fail(fault.User(fault.CommandFailed, "err.detail.host.apt_get_install_failed_job_exit", map[string]string{"install": fmt.Sprint(pkg), "job": fmt.Sprint(res), "exit": fmt.Sprint(code), "u": fmt.Sprint(unit)}, "apt-get install %s failed (job %s, exit %d); see journalctl -u %s", pkg, res, code, unit))
	}
	if err := op.Applied(c.Ctx); err != nil {
		return fail(err)
	}
	if err := op.Commit(c.Ctx); err != nil {
		return fail(err)
	}
	m.Env.Events.Publish(c.Ctx, api.EventAptInstalled, pkg, unit)
	return api.OpResult{OpID: op.ID(), Text: api.Result("result.system.package_installed", "package", pkg, "unit", unit)}, nil
}

// SelfCheck verifies the control plane before the host agent serves (C6):
// the executable and configuration are sealed, the install root is root:root
// and not group/other-writable, the host agent's data directory and
// database are root-only, and the secrets and backups directories can at
// most be traversed by others. The stable link layout.BinLink is checked via the whitelist
// symlink rule; every other path refuses symlinks.
func SelfCheck(files spi.Files, l layout.Layout, executable, config string) error {
	check := func(p string) error {
		if p == layout.BinLink {
			return files.AssertSealedStableLink(p)
		}
		return files.AssertSealedChain(p)
	}
	for _, p := range []string{executable, config} {
		if err := check(p); err != nil {
			return fmt.Errorf("control plane not sealed: %w", err)
		}
	}
	fi, err := files.Stat(l.Root)
	if err != nil {
		return err
	}
	if fi.UID != 0 || fi.Mode&0o022 != 0 {
		return fmt.Errorf("root %s must be root-owned and not group/other-writable (mode %o uid %d)", l.Root, fi.Mode, fi.UID)
	}
	for _, p := range []string{l.Airctl(), l.HostData()} {
		if err := files.AssertSealedChain(p); err != nil {
			return fmt.Errorf("control plane not sealed: %w", err)
		}
	}
	for p, denied := range map[string]uint32{l.HostData(): 0o077, l.Secrets(): 0o066, l.Backups(): 0o066} {
		if err := privateTo(files, p, denied); err != nil {
			return err
		}
	}
	db, err := files.Stat(l.DB())
	if err == nil && (db.UID != 0 || db.Mode&0o077 != 0) {
		return fmt.Errorf("database %s must be root 0600 (mode %o uid %d)", l.DB(), db.Mode, db.UID)
	}
	return nil
}

// privateTo checks that directory p belongs to root and grants none of
// the bits in denied (0o066: traverse at most; 0o077: nothing) to group
// or other.
func privateTo(files spi.Files, p string, denied uint32) error {
	st, err := files.Stat(p)
	if err != nil {
		return err
	}
	if st.UID != 0 || st.Mode&denied != 0 {
		return fmt.Errorf("directory %s must be root's, group and other denied mode bits %o (mode %o uid %d)", p, denied, st.Mode, st.UID)
	}
	return nil
}

// daemonSettings is the host agent's part of the System section: only the
// control service's link and local root ask, never an account the control
// service forwards.
func (m *Module) daemonSettings(c *module.Call) (any, error) {
	if u := c.Subject.User; u != access.Root && u != access.CTLService {
		return nil, fault.User(fault.Denied, "err.detail.host.control_service_local_root_read_host", nil, "only the control service and local root read the host agent's settings")
	}
	res := api.AgentSettingsResult{Agent: m.Settings, Channels: []api.ChannelSummary{}}
	for _, name := range []string{api.ChannelCTL, api.ChannelRemote} {
		if k, ok := m.Links[name]; ok {
			res.Channels = append(res.Channels, api.ChannelSummary{Channel: name, Current: k.Generation()})
		}
	}
	return res, nil
}

func (m *Module) linkCA() (LinkCA, error) {
	if m.LinkCA == nil {
		return nil, fault.User(fault.Unsupported, "err.detail.host.link_ca_neither_tcp_link_nor", nil, "no link CA: neither the TCP link nor a mutual_tls remote CLI entry is configured")
	}
	return m.LinkCA, nil
}

// channelCerts is the record of every link CA certificate (the control service's
// cert module reads it).
func (m *Module) channelCerts(*module.Call) (any, error) {
	r, err := m.linkCA()
	if err != nil {
		return nil, err
	}
	certs, err := r.ChannelCerts()
	return api.ChannelCertsResult{Certs: certs}, err
}

// remoteVerify admits a presented remote CLI certificate (the control
// service's remote entry asks for every connection).
func (m *Module) remoteVerify(c *module.Call) (any, error) {
	r, err := m.linkCA()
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

// certPlace places a site certificate for the control service: the chain and
// the plaintext of the sealed key it certifies, under the placement root.
// The journal records the target and the fingerprints only.
func (m *Module) certPlace(c *module.Call) (any, error) {
	if m.Placement == nil {
		return nil, fault.User(fault.Unsupported, "err.detail.host.placement_is_not_configured_placement_se", nil, "placement is not configured (placement section of the host agent configuration)")
	}
	p := c.Params.(*api.CertPlaceParams)
	op, err := m.Journal.Begin(c.Ctx, string(api.OpSystemCertPlace), p.Target, c.Subject.UID,
		nil, nil)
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
		return nil, fault.User(fault.Unsupported, "err.detail.host.placement_is_not_configured_placement_se", nil, "placement is not configured (placement section of the host agent configuration)")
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
// certificate request (the control service's cert module).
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
