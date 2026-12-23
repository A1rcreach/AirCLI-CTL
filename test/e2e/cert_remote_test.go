package e2e_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

func remoteRequest(t *testing.T, curve elliptic.Curve) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(nil, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "anything"}}, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

// Remote CLI certificates: only an administrator issues and revokes them,
// each through a plan; a new certificate revokes the one before, a
// revoked one is no longer admitted, a request with another key type or
// a broken signature is refused, and without a link CA nothing is issued.
func TestCertRemoteIssueRevoke(t *testing.T) {
	t.Parallel()
	w := world.NewWith(t, world.Options{LinkCA: true})
	csr := remoteRequest(t, elliptic.P256())
	if err := w.As("bob", api.OpCertRemoteCLIIssue, api.CertRemoteIssueParams{Name: "r1", CSR: csr}, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("bob issued: %v", err)
	}
	var first api.CertRemoteIssueResult
	w.Must("alice", api.OpCertRemoteCLIIssue, api.CertRemoteIssueParams{Name: "r1", CSR: csr}, &first)
	if first.OpID == "" || first.Cert.Channel != "remote/r1" || first.Cert.Fingerprint == "" || first.Cert.Generation != 1 || strings.Count(first.Cert.Certificate, "BEGIN CERTIFICATE") != 2 {
		t.Fatalf("issued %+v", first)
	}
	if name, err := w.LinkCA.VerifyRemote(first.Cert.Serial, "airctl-remote-r1"); err != nil || name != "r1" {
		t.Fatalf("verify: %q %v", name, err)
	}
	if _, err := w.LinkCA.VerifyRemote(first.Cert.Serial, "airctl-remote-r2"); err == nil {
		t.Fatal("another name admitted")
	}
	var second api.CertRemoteIssueResult
	w.Must("alice", api.OpCertRemoteCLIIssue, api.CertRemoteIssueParams{Name: "r1", CSR: remoteRequest(t, elliptic.P256())}, &second)
	if _, err := w.LinkCA.VerifyRemote(first.Cert.Serial, "airctl-remote-r1"); err == nil {
		t.Fatal("the certificate before is still admitted")
	}
	var list api.ChannelCertsResult
	w.Must("alice", api.OpCertRemoteCLIList, api.Empty{}, &list)
	if len(list.Certs) != 2 || list.Certs[0].RevokedAt == 0 || list.Certs[1].Serial != second.Cert.Serial || list.Certs[1].RevokedAt != 0 {
		t.Fatalf("list %+v", list.Certs)
	}
	if err := w.As("bob", api.OpCertRemoteCLIList, api.Empty{}, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("bob listed: %v", err)
	}
	if err := w.As("bob", api.OpCertRemoteCLIRevoke, api.CertRemoteRevokeParams{Name: "r1", Reason: "lost"}, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("bob revoked: %v", err)
	}
	if err := w.As("alice", api.OpCertRemoteCLIRevoke, api.CertRemoteRevokeParams{Name: "r1"}, nil); world.Code(err) != api.CodeInvalid {
		t.Fatalf("revoke without a reason: %v", err)
	}
	w.Must("alice", api.OpCertRemoteCLIRevoke, api.CertRemoteRevokeParams{Name: "r1", Reason: "laptop lost"}, nil)
	if ev := ctlEvents(t, w, api.EventCertRemoteCLIRevoked); len(ev) != 1 || ev[0].Channel != "remote/r1" || ev[0].Serial != second.Cert.Serial ||
		ev[0].Reason != "laptop lost" || ev[0].By != "alice" || ev[0].OpID == "" || ev[0].NewSerial != "" {
		t.Fatalf("cert.remote_cli_revoked events %+v", ev)
	}
	if _, err := w.LinkCA.VerifyRemote(second.Cert.Serial, "airctl-remote-r1"); err == nil {
		t.Fatal("a revoked certificate is admitted")
	}
	if err := w.As("alice", api.OpCertRemoteCLIRevoke, api.CertRemoteRevokeParams{Name: "r1", Reason: "again"}, nil); world.Code(err) != api.CodeNotFound {
		t.Fatalf("revoke with nothing current: %v", err)
	}
	for name, bad := range map[string]string{
		"P-384 key":     remoteRequest(t, elliptic.P384()),
		"broken":        strings.Replace(csr, "A", "B", 3),
		"not a request": "hello",
		"two requests":  csr + csr,
	} {
		if err := w.As("alice", api.OpCertRemoteCLIIssue, api.CertRemoteIssueParams{Name: "r2", CSR: bad}, nil); err == nil {
			t.Errorf("%s: issued", name)
		}
	}
	if err := w.As("alice", api.OpCertRemoteCLIIssue, api.CertRemoteIssueParams{Name: "Bad/Name", CSR: csr}, nil); world.Code(err) != api.CodeInvalid {
		t.Errorf("bad name: %v", err)
	}

	plain := world.New(t)
	if err := plain.As("alice", api.OpCertRemoteCLIIssue, api.CertRemoteIssueParams{Name: "r1", CSR: csr}, nil); world.Code(err) != api.CodeUnsupported {
		t.Errorf("no link CA: %v", err)
	}
}

// ctlEvents are the control service's events of kind, oldest first, decoded.
func ctlEvents(t *testing.T, w *world.World, kind string) []api.CertRevoked {
	t.Helper()
	var out []api.CertRevoked
	if err := w.CTLDB.Read(context.Background(), func(tx port.Tx) error {
		es, err := tx.ListEvents(0, 100000)
		for _, e := range es {
			if e.Source == port.SourceControl && e.Kind == kind {
				var ev api.CertRevoked
				if err := json.Unmarshal([]byte(e.Data), &ev); err != nil {
					return err
				}
				out = append(out, ev)
			}
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// The CTL link's certificate: cert.channel.revoke revokes the serial it
// names and the host agent issues the next one in the same plan step (a
// fresh key in the bundle); the revoked serial no longer passes the
// link CA's check, the link keeps working on the new bundle, the event
// and the administrators' notification name both certificates. A stale
// serial is a conflict, remote is refused, and bob may do neither.
func TestCertLinkRevoke(t *testing.T) {
	t.Parallel()
	w := world.NewWith(t, world.Options{LinkCA: true, TCPLink: true})
	var list api.ChannelCertsResult
	w.Must("alice", api.OpCertChannelList, api.Empty{}, &list)
	if len(list.Certs) != 1 || list.Certs[0].Channel != api.ChannelCTL || list.Certs[0].Fingerprint == "" || list.Certs[0].RevokedAt != 0 {
		t.Fatalf("list %+v", list.Certs)
	}
	old := list.Certs[0]
	bundle, _, err := w.Files.ReadFile(w.CTLLink.Bundle(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.As("bob", api.OpCertChannelList, api.Empty{}, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("bob listed: %v", err)
	}
	if err := w.As("bob", api.OpCertChannelRevoke, api.CertChannelRevokeParams{Channel: "ctl", Serial: old.Serial, Reason: "x"}, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("bob revoked: %v", err)
	}
	for name, p := range map[string]api.CertChannelRevokeParams{
		"remote":      {Channel: "remote", Serial: old.Serial, Reason: "x"},
		"other link":  {Channel: "web", Serial: old.Serial, Reason: "x"},
		"no reason":   {Channel: "ctl", Serial: old.Serial},
		"long reason": {Channel: "ctl", Serial: old.Serial, Reason: strings.Repeat("x", 201)},
		"control":     {Channel: "ctl", Serial: old.Serial, Reason: "a\nb"},
		"bad serial":  {Channel: "ctl", Serial: "XYZ", Reason: "x"},
	} {
		if err := w.As("alice", api.OpCertChannelRevoke, p, nil); world.Code(err) != api.CodeInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := w.As("alice", api.OpCertChannelRevoke, api.CertChannelRevokeParams{Channel: "ctl", Serial: "abc", Reason: "x"}, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("stale serial: %v", err)
	}
	if ev := ctlEvents(t, w, api.EventCertChannelRevokeFailed); len(ev) != 1 || ev[0].Serial != "abc" || ev[0].Code != string(api.CodeConflict) || ev[0].By != "alice" {
		t.Fatalf("cert.channel_revoke_failed events %+v", ev)
	}
	held, err := net.Dial("unix", w.LinkSock())
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	health := api.Request{ID: "h", Op: api.OpSystemHealth, Params: json.RawMessage("{}")}
	if r := linkRoundTrip(t, held, health); !r.OK {
		t.Fatalf("link before the revocation: %+v", r)
	}
	var res api.CertChannelRevokeResult
	w.Must("alice", api.OpCertChannelRevoke, api.CertChannelRevokeParams{Channel: "ctl", Serial: old.Serial, Reason: "bundle copied"}, &res)
	if res.OpID == "" || res.Revoked.Serial != old.Serial || res.Revoked.RevokedAt == 0 || res.Current.Serial == old.Serial ||
		res.Current.Generation != old.Generation+1 || res.Current.RevokedAt != 0 || strings.Contains(res.Current.Certificate, "PRIVATE KEY") {
		t.Fatalf("result %+v", res)
	}
	if w.LinkCA.Valid(api.ChannelCTL, old.Serial) || !w.LinkCA.Valid(api.ChannelCTL, res.Current.Serial) {
		t.Fatal("the link CA still admits the revoked certificate, or not the new one")
	}
	// the connection made with the revoked certificate is refused at its
	// next request and closed; a new one (the new bundle) is served
	if r := linkRoundTrip(t, held, health); r.Error == nil || r.Error.Code != api.CodeDenied {
		t.Fatalf("link after the revocation: %+v", r)
	}
	if _, err := api.ReadFrame(held); err == nil {
		t.Fatal("the revoked connection stays open")
	}
	fresh, err := net.Dial("unix", w.LinkSock())
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	if r := linkRoundTrip(t, fresh, health); !r.OK {
		t.Fatalf("new link connection: %+v", r)
	}
	now, _, err := w.Files.ReadFile(w.CTLLink.Bundle(), 1<<20)
	if err != nil || string(now) == string(bundle) || !strings.Contains(string(now), "PRIVATE KEY") {
		t.Fatalf("bundle not replaced: %v", err)
	}
	ev := ctlEvents(t, w, api.EventCertChannelRevoked)
	if len(ev) != 1 || ev[0].Serial != old.Serial || ev[0].Fingerprint != old.Fingerprint || ev[0].NewSerial != res.Current.Serial ||
		ev[0].NewFingerprint != res.Current.Fingerprint || ev[0].NewGeneration != res.Current.Generation || ev[0].By != "alice" ||
		ev[0].Reason != "bundle copied" || ev[0].OpID != res.OpID {
		t.Fatalf("cert.channel_revoked events %+v", ev)
	}
	var notes api.NotifyListResult
	w.Must("alice", api.OpNotifyList, api.NotifyListParams{}, &notes)
	found := false
	for _, n := range notes.Notifications {
		found = found || n.Topic == api.EventCertChannelRevoked
	}
	if !found {
		t.Fatalf("no notification: %+v", notes.Notifications)
	}
	// the old serial again: the certificate changed
	if err := w.As("alice", api.OpCertChannelRevoke, api.CertChannelRevokeParams{Channel: "ctl", Serial: old.Serial, Reason: "again"}, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("revoked serial again: %v", err)
	}
	if ev := ctlEvents(t, w, api.EventCertChannelRevokeFailed); len(ev) != 2 {
		t.Fatalf("cert.channel_revoke_failed events %+v", ev)
	}
	// every revocation request is audited (intent and result), with the
	// event's request id
	ok := false
	for _, r := range w.CTLAudit() {
		ok = ok || (r.Op == string(api.OpCertChannelRevoke) && r.RequestID == ev[0].RequestID && r.Phase == "result" && r.Outcome == "ok")
	}
	if !ok {
		t.Fatal("no audited result with the event's request id")
	}
}

// Without the TCP link the CTL link has no certificate to revoke.
func TestCertLinkRevokeUnconfigured(t *testing.T) {
	t.Parallel()
	w := world.NewWith(t, world.Options{LinkCA: true})
	if err := w.As("alice", api.OpCertChannelRevoke, api.CertChannelRevokeParams{Channel: "ctl", Serial: "ab", Reason: "x"}, nil); world.Code(err) != api.CodeNotFound {
		t.Fatalf("revoke without the TCP link: %v", err)
	}
}

func linkRoundTrip(t *testing.T, c net.Conn, req api.Request) api.Response {
	t.Helper()
	if err := api.WriteFrame(c, req); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	raw, err := api.ReadFrame(c)
	if err != nil {
		t.Fatal(err)
	}
	var r api.Response
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	return r
}
