// Package cert is the CTL service's certificate module. Site
// certificates (site.go): their public records in ctl.db (certs), the
// keys only in the daemon (refactor-plan D-13). It also manages the
// remote CLI certificates of the mutual TLS remote CLI entry: a remote
// host makes its own key and certificate request (airctl cert remote
// request), an administrator has the daemon's link CA sign it or revoke
// it. Signing and revocation are plans (linkca.issue, linkca.revoke) with
// the CTL service's audit and the daemon's journal; the record itself is
// the link CA's (the daemon's), never ctl.db, and no private key ever
// reaches the CTL service.
package cert

import (
	"context"
	"log/slog"

	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// Machine reads the link CA's certificates.
type Machine interface {
	LinkCerts(ctx context.Context) (api.LinkCertsResult, error)
	// CertKeygen has the daemon make an ACME order's key (kept there in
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
type Events interface {
	Publish(ctx context.Context, kind, subject, data string)
	Append(r port.EventRepo, kind, subject, data string) error
	Published(kind string)
}

// Notifier stores a notification once per dedupe key (control/app/notify).
type Notifier interface {
	Notify(ctx context.Context, d dn.Draft, eventKey string) error
}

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

// Ops is the module's operation table: administrators only. Revoking
// cuts a remote host off or replaces the CTL link's certificate:
// hold-confirmed.
func (m *Module) Ops() []module.OpDef {
	return []module.OpDef{
		{Op: api.OpCertLinkList, Class: policy.AdminOnly, Effect: module.Read, Resource: module.SystemResource, Handler: m.linkList},
		{Op: api.OpCertLinkRevoke, Class: policy.AdminOnly, Effect: module.Write, Confirm: module.ConfirmHold, Resource: module.SystemResource, Handler: m.linkRevoke},
		{Op: api.OpCertRemoteList, Class: policy.AdminOnly, Effect: module.Read, Resource: module.SystemResource, Handler: m.remoteList},
		{Op: api.OpCertRemoteIssue, Class: policy.AdminOnly, Effect: module.Write, Confirm: module.ConfirmClick, Resource: module.SystemResource, Handler: m.remoteIssue},
		{Op: api.OpCertRemoteRevoke, Class: policy.AdminOnly, Effect: module.Write, Confirm: module.ConfirmHold, Resource: module.SystemResource, Handler: m.remoteRevoke},
		{Op: api.OpCertList, Class: policy.PublicRead, Effect: module.Read, Resource: module.SystemResource, Handler: m.siteList},
		{Op: api.OpCertShow, Class: policy.PublicRead, Effect: module.Read, Resource: module.SystemResource, Handler: m.siteShow},
		{Op: api.OpCertImport, Class: policy.AdminOnly, Effect: module.Write, Confirm: module.ConfirmClick, Resource: module.SystemResource, Handler: m.siteImport},
		{Op: api.OpCertACME, Class: policy.AdminOnly, Effect: module.Write, Confirm: module.ConfirmClick, Resource: module.SystemResource, Handler: m.siteACME},
		{Op: api.OpCertDelete, Class: policy.AdminOnly, Effect: module.Write, Confirm: module.ConfirmHold, Resource: module.SystemResource, Handler: m.siteDelete},
		{Op: api.OpCertRenew, Class: policy.LinkOnly, Effect: module.Write, Confirm: module.ConfirmClick, Resource: module.SystemResource, Handler: m.siteRenew},
	}
}
