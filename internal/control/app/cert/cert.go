// Package cert is the control service's certificate module. Site
// certificates (site.go): their public records in ctl.db (certs), the
// keys only in the host agent (refactor-plan D-13). It also manages the
// remote CLI certificates of the mutual TLS remote CLI entry: a remote
// host makes its own key and certificate request (airctl cert remote-cli
// request), an administrator has the host agent's link CA sign it or revoke
// it. Signing and revocation are plans (linkca.issue, linkca.revoke) with
// the control service's audit and the host agent's journal; the record itself is
// the link CA's (the host agent's), never ctl.db, and no private key ever
// reaches the control service.
package cert

import (
	"context"
	"log/slog"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// Machine reads the link CA's certificates.
type Machine interface {
	ChannelCerts(ctx context.Context) (api.ChannelCertsResult, error)
	// CertKeygen has the host agent make an ACME order's key (kept there in
	// memory) and returns its PEM certificate request.
	CertKeygen(ctx context.Context, name string, domains []string) (api.CertKeygenResult, error)
}

// Plans sends the request's plan (control/app/machine.Planner): Apply
// for the remote CLI certificates (no record in ctl.db), Change for the
// site certificates (their record is the pending change the plan's
// commit applies; Pend and Recorded for a deletion), Query for a renewal run again under its request id.
type Plans interface {
	Apply(c *module.Call, subject string, revision int64, steps ...api.Step) (api.PlanStatus, error)
	Change(c *module.Call, f module.Finisher, kind string, data []byte, subject string, revision int64, steps ...api.Step) (api.PlanStatus, error)
	// Pend and Recorded split Change for a deletion whose precondition
	// is checked in the transaction that records its pending row.
	Begin(c *module.Call) error
	Pend(c *module.Call, kind string, data []byte) port.Pending
	Recorded(c *module.Call, f module.Finisher, kind string, data []byte, subject string, revision int64, steps ...api.Step) (api.PlanStatus, error)
	Query(ctx context.Context, requestID string) (api.PlanStatus, error)
}

// Events records business events (control/app/events): Append and
// Published in a write transaction and after its commit, Publish on its
// own.
type Events = module.TransactionalEvents

// Notifier stores a notification once per dedupe key (control/app/notify).
type Notifier = module.Notifier

// Changed hears that a site certificate was installed (control/app/gateway
// places it again).
type Changed interface {
	CertChanged(name string)
}

// SettingReader reads a setting's effective value (control/app/setting).
type SettingReader interface {
	Int(ctx context.Context, key setting.Key) (int64, error)
}

// Module is the certificate module of the control plane.
type Module struct {
	Env     module.Env
	Store   port.UnitOfWork[Repo]
	Planner Plans
	Machine Machine
	ACME    ACME
	Events  Events
	// Notifier, Settings and Requests serve the hourly scan (Run):
	// expiry notices and automatic renewal.
	Notifier Notifier
	Values   SettingReader
	Requests module.Requests
	// Changed hears every installed site certificate (nil: nobody).
	Changed Changed
	Log     *slog.Logger
}

// Name is the module name.
func (m *Module) Name() string { return "cert" }

// certName loads the site certificate a NameParams names.
var certName = module.Named(module.Cert, func(p *api.NameParams) string { return p.Name })

// Ops is the module's operation table: administrators only. Revoking
// cuts a remote host off or replaces the CTL link's certificate:
// critical-confirmed.
func (m *Module) Ops() []module.OpDef {
	auth := api.OpMeta{Mode: api.ModeAuthorized}
	internal := api.OpMeta{Mode: api.ModeInternal}
	return []module.OpDef{
		module.Typed(module.OpDef{Op: api.OpCertChannelList, Meta: auth, Effect: module.Read, Resource: module.Kind(module.ChannelCert)}, m.linkList),
		module.Typed(module.OpDef{Op: api.OpCertChannelRevoke, Meta: auth, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: module.Named(module.ChannelCert, func(p *api.CertChannelRevokeParams) string { return p.Channel })}, m.linkRevoke),
		module.Typed(module.OpDef{Op: api.OpCertRemoteCLIList, Meta: auth, Effect: module.Read, Resource: module.Kind(module.RemoteCLICert)}, m.remoteList),
		module.Typed(module.OpDef{Op: api.OpCertRemoteCLIIssue, Meta: auth, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: module.Named(module.RemoteCLICert, func(p *api.CertRemoteIssueParams) string { return p.Name })}, m.remoteIssue),
		module.Typed(module.OpDef{Op: api.OpCertRemoteCLIRevoke, Meta: auth, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: module.Named(module.RemoteCLICert, func(p *api.CertRemoteRevokeParams) string { return p.Name })}, m.remoteRevoke),
		module.Typed(module.OpDef{Op: api.OpCertList, Meta: auth, Effect: module.Read, Resource: module.Kind(module.Cert), ListFilter: certItems()}, m.siteList),
		module.Typed(module.OpDef{Op: api.OpCertShow, Meta: auth, Effect: module.Read, Resource: certName}, m.siteShow),
		module.Typed(module.OpDef{Op: api.OpCertImport, Meta: auth, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: module.Named(module.Cert, func(p *api.CertImportParams) string { return p.Name })}, m.siteImport),
		module.Typed(module.OpDef{Op: api.OpCertACME, Meta: auth, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: module.Named(module.Cert, func(p *api.CertACMEParams) string { return p.Name })}, m.siteACME),
		module.Typed(module.OpDef{Op: api.OpCertDelete, Meta: auth, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: certName}, m.siteDelete),
		module.Typed(module.OpDef{Op: api.OpCertRenew, Meta: internal, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: certName}, m.siteRenew),
	}
}

func certItems() *module.ListFilter {
	return module.FieldItems(
		api.OpCertShow,
		module.Cert,
		func(r api.CertListResult) []api.SiteCert { return r.Certs },
		func(r api.CertListResult, kept []api.SiteCert) api.CertListResult { r.Certs = kept; return r },
		func(c api.SiteCert) string { return c.Name },
	)
}
