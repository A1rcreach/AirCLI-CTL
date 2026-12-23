package cert

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dcert "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/cert"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/periodic"
)

// ScanEvery is the period of the certificate scan; RenewBackoff is how
// long a failed automatic renewal waits before the next try (ACME rate
// limits).
const (
	ScanEvery    = time.Hour
	RenewBackoff = 6 * time.Hour
)

// Run scans the site certificates every ScanEvery until ctx ends.
func (m *Module) Run(ctx context.Context) { periodic.Run(ctx, ScanEvery, m.Scan) }

func (m *Module) log() *slog.Logger {
	if m.Log == nil {
		return slog.Default()
	}
	return m.Log
}

// RenewID is the request id of the automatic renewal of c: the same for
// a run again after a crash (the plan's idempotency key "ctl:<id>"
// answers it), new after each failure (RenewAfter moves). Certificate
// names are [a-z][a-z0-9-], so the id is [a-z0-9:-]: valid in an
// idempotency key, never a path.
func RenewID(c dcert.Cert) string {
	return fmt.Sprintf("renew:%s:%d:%d", c.Name, c.NotAfter, c.RenewAfter)
}

// Scan renews the ACME certificates due (a third of their lifetime left,
// and past a failure's backoff) and tells the administrators, once per
// expiry date, of every certificate expiring within cert.notice_days.
func (m *Module) Scan(ctx context.Context) {
	days, err := m.Values.Int(ctx, NoticeDays)
	if err != nil {
		m.log().Warn("certificate scan: setting unreadable, using the default", "err", err)
		days, err = setting.IntValue(m.Settings().Default(NoticeDays))
		if err != nil {
			m.log().Error("certificate scan: default unreadable", "err", err)
			return
		}
	}
	var certs []dcert.Cert
	if err := m.Store.Read(ctx, func(r Repo) error {
		var err error
		certs, err = r.ListCerts()
		return err
	}); err != nil {
		m.log().Error("certificate scan", "err", err)
		return
	}
	for _, c := range certs {
		now := m.Env.Now().Unix()
		if c.Source == dcert.SourceACME && m.ACME.Client != nil && m.ACME.Directory != "" && now >= c.RenewAt() && now >= c.RenewAfter {
			err := m.renew(ctx, c)
			if err == nil {
				continue
			}
			m.renewFailed(ctx, c, err)
		}
		if c.NotAfter-now < days*86400 && c.NotifiedFor != c.NotAfter {
			m.expiring(ctx, c)
		}
	}
}

// renew runs cert.renew as the renewal's internal principal: the same
// dispatch, authorization, audit and plan as any request.
func (m *Module) renew(ctx context.Context, c dcert.Cert) error {
	return module.Internal(ctx, m.Requests, module.InternalCaller(module.RenewPrincipal), RenewID(c), api.OpCertRenew, api.NameParams{Name: c.Name})
}

// renewFailed tells the administrators once per expiry date and moves the
// next try RenewBackoff ahead (in the record: it survives a restart).
func (m *Module) renewFailed(ctx context.Context, c dcert.Cert, cause error) {
	next := m.Env.Now().Add(RenewBackoff)
	m.log().Warn("automatic certificate renewal failed", "cert", c.Name, "err", cause, "next", next)
	_ = m.Notifier.Emit(ctx, dn.SignalFromDraft(dn.Draft{Topic: api.TopicCertRenewalFailed, Severity: dn.Warn, Subject: c.Name,
		Title: dn.T(api.NotifyTitle(api.TopicCertRenewalFailed), "name", c.Name),
		Body: dn.T(api.NotifyBody(api.TopicCertRenewalFailed), "error", cause.Error(), "not_after", api.TimeArg(time.Unix(c.NotAfter, 0)),
			"next", api.TimeArg(next)),
		Audience: dn.Audience{Kind: dn.Admins}}, fmt.Sprintf("cert-renew-failed:%s:%d", c.Name, c.NotAfter)))
	m.mark(ctx, c, func(r *dcert.Cert) { r.RenewAfter = next.Unix() })
}

// expiring tells the administrators once per expiry date.
func (m *Module) expiring(ctx context.Context, c dcert.Cert) {
	if err := m.Notifier.Emit(ctx, dn.SignalFromDraft(dn.Draft{Topic: api.TopicCertExpiring, Severity: dn.Warn, Subject: c.Name,
		Title:    dn.T(api.NotifyTitle(api.TopicCertExpiring), "name", c.Name, "not_after", api.TimeArg(time.Unix(c.NotAfter, 0))),
		Body:     dn.T(api.NotifyBody(api.TopicCertExpiring), "domains", strings.Join(c.Domains, ", "), "source", c.Source),
		Audience: dn.Audience{Kind: dn.Admins}}, fmt.Sprintf("cert-expiry:%s:%d", c.Name, c.NotAfter))); err != nil {
		return
	}
	m.mark(ctx, c, func(r *dcert.Cert) { r.NotifiedFor = r.NotAfter })
}

// mark updates c's record in one write transaction, unless it changed
// since the scan read it (another certificate is current then).
func (m *Module) mark(ctx context.Context, c dcert.Cert, f func(*dcert.Cert)) {
	err := m.Store.Write(ctx, func(r Repo) error {
		cur, err := r.GetCert(c.Name)
		if err != nil || cur.NotAfter != c.NotAfter {
			return err
		}
		f(&cur)
		return r.PutCert(cur, m.Env.Now().Unix())
	})
	if err != nil && fault.KindOf(err) != fault.NotFound {
		m.log().Error("certificate record not updated", "cert", c.Name, "err", err)
	}
}

// siteRenew renews an ACME certificate for its names (cert.renew, the
// renewal principal's one operation). Run again under the same request id
// (after a crash) it orders nothing when the plan already went out: a
// committed plan is the renewal (its record is applied when the request
// is settled); any other state is a failure.
func (m *Module) siteRenew(c module.TypedCall[api.NameParams]) (any, error) {
	name := c.Params.Name
	cur, found, err := m.siteCurrent(c.Call, name)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "certificate", "name": fmt.Sprint(name)}, "certificate %s not found", name)
	}
	if cur.Source != dcert.SourceACME {
		return nil, fault.User(fault.Invalid, "err.detail.cert.certificate_is_imported_not_renewed_auto", map[string]string{"certificate": fmt.Sprint(name)}, "certificate %s is imported, not renewed automatically", name)
	}
	st, err := m.Planner.Query(c.Ctx, c.RequestID)
	switch {
	case err == nil && st.State == "committed":
		return api.CertResult{OpID: st.OpID, Cert: siteAPI(cur, false)}, nil
	case err == nil:
		return nil, fault.User(fault.Conflict, "err.detail.cert.renewal_already_sent_plan", map[string]string{"renewal": fmt.Sprint(c.RequestID), "value": fmt.Sprint(st.State), "other": fmt.Sprint(st.Error)}, "the renewal %s already sent its plan: %s %s", c.RequestID, st.State, st.Error)
	case api.AsError(err).Code != api.CodeNotFound:
		return nil, err
	}
	return m.order(c.Call, name, cur.Domains)
}
