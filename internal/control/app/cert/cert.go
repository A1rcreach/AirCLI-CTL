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
	"encoding/json"
	"log/slog"
	"slices"

	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Machine reads the link CA's record of remote CLI certificates.
type Machine interface {
	RemoteCerts(ctx context.Context) (api.RemoteCertsResult, error)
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

// Notifier stores a notification once per dedupe key (control/app/notify).
type Notifier interface {
	Notify(ctx context.Context, d dn.Draft, eventKey string) error
}

// Changed hears that a site certificate was installed (control/app/gateway
// places it again).
type Changed interface {
	CertChanged(name string)
}

// Settings reads a run-time setting (control/app/settings).
type Settings interface {
	Int(ctx context.Context, key setting.Key) (int64, error)
}

// Module is the certificate module of the control plane.
type Module struct {
	Env     module.Env
	Store   port.UnitOfWork[Repo]
	Planner Plans
	Machine Machine
	ACME    ACME
	// Notifier, Settings and Requests serve the hourly scan (Run):
	// expiry notices and automatic renewal.
	Notifier Notifier
	Settings Settings
	Requests module.Requests
	// Changed hears every installed site certificate (nil: nobody).
	Changed Changed
	Log     *slog.Logger
}

// Name is the module name.
func (m *Module) Name() string { return "cert" }

// Ops is the module's operation table: administrators only. Revoking
// cuts a remote host off: hold-confirmed.
func (m *Module) Ops() []module.OpDef {
	return []module.OpDef{
		{Op: api.OpCertRemoteList, Class: policy.AdminOnly, Effect: module.Read, Resource: module.SystemResource, Handler: m.list},
		{Op: api.OpCertRemoteIssue, Class: policy.AdminOnly, Effect: module.Write, Confirm: module.ConfirmClick, Resource: module.SystemResource, Handler: m.issue},
		{Op: api.OpCertRemoteRevoke, Class: policy.AdminOnly, Effect: module.Write, Confirm: module.ConfirmHold, Resource: module.SystemResource, Handler: m.revoke},
		{Op: api.OpCertList, Class: policy.PublicRead, Effect: module.Read, Resource: module.SystemResource, Handler: m.siteList},
		{Op: api.OpCertShow, Class: policy.PublicRead, Effect: module.Read, Resource: module.SystemResource, Handler: m.siteShow},
		{Op: api.OpCertImport, Class: policy.AdminOnly, Effect: module.Write, Confirm: module.ConfirmClick, Resource: module.SystemResource, Handler: m.siteImport},
		{Op: api.OpCertACME, Class: policy.AdminOnly, Effect: module.Write, Confirm: module.ConfirmClick, Resource: module.SystemResource, Handler: m.siteACME},
		{Op: api.OpCertDelete, Class: policy.AdminOnly, Effect: module.Write, Confirm: module.ConfirmHold, Resource: module.SystemResource, Handler: m.siteDelete},
		{Op: api.OpCertRenew, Class: policy.LinkOnly, Effect: module.Write, Confirm: module.ConfirmClick, Resource: module.SystemResource, Handler: m.siteRenew},
	}
}

func (m *Module) list(c *module.Call) (any, error) {
	return m.Machine.RemoteCerts(c.Ctx)
}

// current is name's current certificate (ok false: none).
func (m *Module) current(ctx context.Context, name string) (api.RemoteCert, bool, error) {
	all, err := m.Machine.RemoteCerts(ctx)
	if err != nil {
		return api.RemoteCert{}, false, err
	}
	for _, rc := range slices.Backward(all.Certs) {
		if rc.Name == name && rc.RevokedAt == 0 {
			return rc, true, nil
		}
	}
	return api.RemoteCert{}, false, nil
}

func checkName(name string) error {
	if !api.RemoteName.MatchString(name) {
		return fault.New(fault.Invalid, "remote certificate name %q: lower-case letters, digits and -, at most 32", name)
	}
	return nil
}

// issue signs the request as name's next certificate; the one before (if
// any) is revoked in the same step.
func (m *Module) issue(c *module.Call) (any, error) {
	p := c.Params.(*api.CertRemoteIssueParams)
	if err := checkName(p.Name); err != nil {
		return nil, err
	}
	cur, _, err := m.current(c.Ctx, p.Name)
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(api.LinkCAIssue{CSR: p.CSR})
	if err != nil {
		return nil, err
	}
	st, err := m.Planner.Apply(c, "remote/"+p.Name, 0, api.Step{Intent: api.IntentLinkCAIssue, Target: "remote/" + p.Name, Expect: cur.Serial, Payload: payload})
	if err != nil {
		return nil, err
	}
	now, ok, err := m.current(c.Ctx, p.Name)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fault.New(fault.Internal, "the link CA has no current certificate %s after issuing it", p.Name)
	}
	return api.CertRemoteIssueResult{OpID: st.OpID, Cert: now}, nil
}

// revoke revokes name's current certificate.
func (m *Module) revoke(c *module.Call) (any, error) {
	p := c.Params.(*api.NameParams)
	if err := checkName(p.Name); err != nil {
		return nil, err
	}
	cur, ok, err := m.current(c.Ctx, p.Name)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fault.New(fault.NotFound, "remote certificate %s has no current certificate", p.Name)
	}
	st, err := m.Planner.Apply(c, "remote/"+p.Name, 0, api.Step{Intent: api.IntentLinkCARevoke, Target: "remote/" + p.Name, Expect: cur.Serial})
	if err != nil {
		return nil, err
	}
	return api.OpResult{OpID: st.OpID, Message: "remote certificate " + p.Name + " (" + cur.Serial + ") revoked"}, nil
}
