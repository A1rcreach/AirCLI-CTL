package cert

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// The link CA's certificates (the host agent's record, read over the link as
// system.channel.certs): the CTL link's client certificate (cert.channel.*) and
// the remote CLI certificates (cert.remote_cli.*).

// KindRevoke is the pending change kind of a certificate revocation: its
// data is the event (api.CertRevoked) the plan's commit writes (Finish
// of Revocations), so an event means the revocation committed.
const KindRevoke = "cert.revoke"

// serialPattern is a serial as the link CA records it.
var serialPattern = regexp.MustCompile(`^[0-9a-f]{1,40}$`)

func checkReason(r string) error {
	return validate.Text(r, "reason", 200)
}

// channelCerts are the host agent's certificates of the links keep accepts.
func (m *Module) channelCerts(ctx context.Context, keep func(link string) bool) (api.ChannelCertsResult, error) {
	all, err := m.Machine.ChannelCerts(ctx)
	out := api.ChannelCertsResult{Certs: []api.ChannelCert{}}
	for _, c := range all.Certs {
		if keep(c.Channel) {
			out.Certs = append(out.Certs, c)
		}
	}
	return out, err
}

func isCTL(link string) bool    { return link == api.ChannelCTL }
func isRemote(link string) bool { return strings.HasPrefix(link, api.ChannelRemotePrefix) }

// current is link's current certificate (ok false: none).
func (m *Module) current(ctx context.Context, link string) (api.ChannelCert, bool, error) {
	all, err := m.channelCerts(ctx, func(l string) bool { return l == link })
	if err != nil {
		return api.ChannelCert{}, false, err
	}
	for _, rc := range slices.Backward(all.Certs) {
		if rc.RevokedAt == 0 {
			return rc, true, nil
		}
	}
	return api.ChannelCert{}, false, nil
}

// bySerial is link's certificate with serial (ok false: none).
func (m *Module) bySerial(ctx context.Context, link, serial string) (api.ChannelCert, bool, error) {
	all, err := m.channelCerts(ctx, func(l string) bool { return l == link })
	for _, rc := range all.Certs {
		if rc.Serial == serial {
			return rc, true, err
		}
	}
	return api.ChannelCert{}, false, err
}

func (m *Module) linkList(c module.TypedCall[api.Empty]) (any, error) {
	return m.channelCerts(c.Ctx, isCTL)
}

func (m *Module) remoteList(c module.TypedCall[api.Empty]) (any, error) {
	return m.channelCerts(c.Ctx, isRemote)
}

func checkName(name string) error {
	if !api.RemoteName.MatchString(name) {
		return fault.User(fault.Invalid, "err.detail.cert.remote_certificate_name_lower_case_lette", map[string]string{"name": fmt.Sprint(name)}, "remote certificate name %q: lower-case letters, digits and -, at most 32", name)
	}
	return nil
}

// remoteIssue signs the request as name's next certificate; the one
// before (if any) is revoked in the same step.
func (m *Module) remoteIssue(c module.TypedCall[api.CertRemoteIssueParams]) (any, error) {
	p := c.Params
	if err := checkName(p.Name); err != nil {
		return nil, err
	}
	link := api.ChannelRemotePrefix + p.Name
	cur, _, err := m.current(c.Ctx, link)
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(api.LinkCAIssue{CSR: p.CSR})
	if err != nil {
		return nil, err
	}
	st, err := m.Planner.Apply(c.Call, link, 0, api.Step{Intent: api.IntentLinkCAIssue, Target: link, Expect: cur.Serial, Payload: payload})
	if err != nil {
		return nil, err
	}
	now, ok, err := m.current(c.Ctx, link)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fault.User(fault.Internal, "err.detail.cert.link_ca_current_certificate_issuing", map[string]string{"certificate": fmt.Sprint(link)}, "the link CA has no current certificate %s after issuing it", link)
	}
	return api.CertRemoteIssueResult{OpID: st.OpID, Cert: now}, nil
}

// revocation is the event data of revoking cur.
func revocation(c *module.Call, cur api.ChannelCert, reason string) api.CertRevoked {
	return api.CertRevoked{RequestID: c.RequestID, By: c.Caller.User, Via: c.Caller.Via, Channel: cur.Channel, Serial: cur.Serial,
		Fingerprint: cur.Fingerprint, Generation: cur.Generation, Reason: reason}
}

// remoteRevoke revokes name's current certificate: the next request on
// a connection made with it is refused.
func (m *Module) remoteRevoke(c module.TypedCall[api.CertRemoteRevokeParams]) (any, error) {
	p := c.Params
	if err := checkName(p.Name); err != nil {
		return nil, err
	}
	if err := checkReason(p.Reason); err != nil {
		return nil, err
	}
	link := api.ChannelRemotePrefix + p.Name
	cur, ok, err := m.current(c.Ctx, link)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fault.User(fault.NotFound, "err.detail.cert.remote_certificate_current_certificate", map[string]string{"certificate": fmt.Sprint(p.Name)}, "remote certificate %s has no current certificate", p.Name)
	}
	data, err := json.Marshal(revocation(c.Call, cur, p.Reason))
	if err != nil {
		return nil, err
	}
	st, err := m.Planner.Change(c.Call, Revocations{m}, KindRevoke, data, link, 0, api.Step{Intent: api.IntentLinkCARevoke, Target: link, Expect: cur.Serial})
	if err != nil {
		return nil, err
	}
	return api.OpResult{OpID: st.OpID, Text: api.Result("result.cert.remote_revoked", "name", p.Name, "serial", cur.Serial)}, nil
}

// linkRevoke revokes the CTL link's current certificate and has the
// host agent issue the next one in the same plan step (linkca.issue on the
// target ctl): the CTL link is never without a certificate, the control
// service reads the new bundle at its next dial, and a connection still
// on the revoked certificate is dropped at its next frame.
func (m *Module) linkRevoke(c module.TypedCall[api.CertChannelRevokeParams]) (any, error) {
	p := c.Params
	switch p.Channel {
	case api.ChannelCTL:
	case api.ChannelRemote:
		return nil, fault.User(fault.Invalid, "err.detail.cert.remote_cli_entry_s_server_certificate", map[string]string{"lives": "24 hours"}, "the remote CLI entry's server certificate is not revoked: clients do not check a server certificate's revocation, it lives %s instead", "24 hours")
	default:
		return nil, fault.User(fault.Invalid, "err.detail.cert.link_only_can_be_revoked", map[string]string{"link": fmt.Sprint(p.Channel), "value": fmt.Sprint(api.ChannelCTL)}, "link %q: only %s can be revoked", p.Channel, api.ChannelCTL)
	}
	if !serialPattern.MatchString(p.Serial) {
		return nil, fault.User(fault.Invalid, "err.detail.cert.serial_lower_case_hexadecimal_cert_channel", map[string]string{"serial": fmt.Sprint(p.Serial)}, "serial %q: lower-case hexadecimal, as cert channel list shows it", p.Serial)
	}
	if err := checkReason(p.Reason); err != nil {
		return nil, err
	}
	// from here on a failure is recorded (cert.channel_revoke_failed): the
	// request was well-formed and the revocation did not happen
	ev := api.CertRevoked{RequestID: c.RequestID, By: c.Caller.User, Via: c.Caller.Via, Channel: api.ChannelCTL, Serial: p.Serial, Reason: p.Reason}
	res, err := m.linkRevokeRun(c.Call, &ev)
	if err != nil {
		ev.Code = string(module.Code(err))
		m.publish(c.Ctx, api.EventCertChannelRevokeFailed, ev)
		return nil, err
	}
	return res, nil
}

// linkRevokeRun checks that ev's serial is the current certificate and
// sends the plan; ev gains the certificate's details.
func (m *Module) linkRevokeRun(c *module.Call, ev *api.CertRevoked) (api.CertChannelRevokeResult, error) {
	cur, ok, err := m.current(c.Ctx, api.ChannelCTL)
	if err != nil {
		return api.CertChannelRevokeResult{}, err
	}
	if !ok {
		return api.CertChannelRevokeResult{}, fault.User(fault.NotFound, "err.detail.cert.ctl_link_certificate_web_channel_tcp", nil, "the CTL link has no certificate (web.channel is not tcp)")
	}
	if cur.Serial != ev.Serial {
		return api.CertChannelRevokeResult{}, fault.User(fault.Conflict, "err.detail.cert.ctl_link_s_current_certificate_renewed", map[string]string{"serial": fmt.Sprint(cur.Serial), "want": fmt.Sprint(ev.Serial)}, "the CTL link's current certificate is %s, not %s (renewed since?)", cur.Serial, ev.Serial)
	}
	ev.Fingerprint, ev.Generation = cur.Fingerprint, cur.Generation
	data, err := json.Marshal(ev)
	if err != nil {
		return api.CertChannelRevokeResult{}, err
	}
	st, err := m.Planner.Change(c, Revocations{m}, KindRevoke, data, api.ChannelCTL, 0, api.Step{Intent: api.IntentLinkCAIssue, Target: api.ChannelCTL, Expect: cur.Serial})
	if err != nil {
		return api.CertChannelRevokeResult{}, err
	}
	revoked, _, err := m.bySerial(c.Ctx, api.ChannelCTL, cur.Serial)
	if err != nil {
		return api.CertChannelRevokeResult{}, err
	}
	next, ok, err := m.current(c.Ctx, api.ChannelCTL)
	if err != nil {
		return api.CertChannelRevokeResult{}, err
	}
	if !ok {
		return api.CertChannelRevokeResult{}, fault.User(fault.Internal, "err.detail.cert.ctl_link_current_certificate_revocation", nil, "the CTL link has no current certificate after the revocation")
	}
	return api.CertChannelRevokeResult{OpID: st.OpID, Revoked: revoked, Current: next}, nil
}

// publish records an event outside a transaction (a failure: nothing
// committed).
func (m *Module) publish(ctx context.Context, kind string, ev api.CertRevoked) {
	raw, err := json.Marshal(ev)
	if err != nil {
		return
	}
	m.Events.Publish(ctx, kind, subjectOf(ev.Channel), string(raw))
}

// subjectOf is an event's subject: ctl, or the remote CLI name.
func subjectOf(link string) string {
	return strings.TrimPrefix(link, api.ChannelRemotePrefix)
}

// Revocations finishes a revocation whose plan committed: it writes the
// event (cert.channel_revoked with the certificate issued in its place, or
// cert.remote_cli_revoked) and deletes the pending row in one transaction;
// a revoked CTL link certificate also notifies the administrators
// (once per serial). It runs again harmlessly: a finished revocation
// has no pending row left.
type Revocations struct{ m *Module }

// Revocations is the Finisher of KindRevoke.
func (m *Module) Revocations() Revocations { return Revocations{m} }

// Finish implements module.Finisher.
func (f Revocations) Finish(ctx context.Context, requestID string, data []byte) error {
	m := f.m
	var ev api.CertRevoked
	if err := jsonstrict.Decode(data, &ev); err != nil {
		return err
	}
	if err := m.Store.Read(ctx, func(r Repo) error { _, err := r.GetPending(requestID); return err }); errors.Is(err, fault.NotFound) {
		return nil
	} else if err != nil {
		return err
	}
	st, err := m.Planner.Query(ctx, requestID)
	if err != nil {
		return err
	}
	ev.OpID = st.OpID
	kind := api.EventCertRemoteCLIRevoked
	if ev.Channel == api.ChannelCTL {
		kind = api.EventCertChannelRevoked
		all, err := m.channelCerts(ctx, isCTL)
		if err != nil {
			return err
		}
		for _, c := range all.Certs {
			if c.Generation == ev.Generation+1 {
				ev.NewSerial, ev.NewFingerprint, ev.NewGeneration = c.Serial, c.Fingerprint, c.Generation
			}
		}
		if err := m.Notifier.Emit(ctx, dn.SignalFromDraft(dn.Draft{Topic: api.EventCertChannelRevoked, Severity: dn.Warn, Subject: api.ChannelCTL,
			Title: dn.T(api.NotifyTitle(api.EventCertChannelRevoked), "serial", ev.Serial), Body: dn.T(api.NotifyBody(api.EventCertChannelRevoked), "by", ev.By, "reason", ev.Reason),
			Audience: dn.Audience{Kind: dn.Admins}, DedupeKey: api.EventCertChannelRevoked + ":" + ev.Serial}, "")); err != nil {
			return err
		}
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	if err := m.Store.Write(ctx, func(r Repo) error {
		if _, err := r.GetPending(requestID); errors.Is(err, fault.NotFound) {
			return nil
		} else if err != nil {
			return err
		}
		if err := m.Events.Append(r, kind, subjectOf(ev.Channel), string(raw)); err != nil {
			return err
		}
		return r.DeletePending(requestID)
	}); err != nil {
		return err
	}
	m.Events.Published(kind)
	return nil
}
