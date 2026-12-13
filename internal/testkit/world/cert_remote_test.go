package world

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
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
	w := NewWith(t, Options{LinkCA: true})
	csr := remoteRequest(t, elliptic.P256())
	if err := w.As("bob", api.OpCertRemoteIssue, api.CertRemoteIssueParams{Name: "r1", CSR: csr}, nil); Code(err) != api.CodeDenied {
		t.Fatalf("bob issued: %v", err)
	}
	var first api.CertRemoteIssueResult
	w.Must("alice", api.OpCertRemoteIssue, api.CertRemoteIssueParams{Name: "r1", CSR: csr}, &first)
	if first.OpID == "" || first.Cert.Name != "r1" || first.Cert.Generation != 1 || strings.Count(first.Cert.Certificate, "BEGIN CERTIFICATE") != 2 {
		t.Fatalf("issued %+v", first)
	}
	if name, err := w.LinkCA.VerifyRemote(first.Cert.Serial, "airctl-remote-r1"); err != nil || name != "r1" {
		t.Fatalf("verify: %q %v", name, err)
	}
	if _, err := w.LinkCA.VerifyRemote(first.Cert.Serial, "airctl-remote-r2"); err == nil {
		t.Fatal("another name admitted")
	}
	var second api.CertRemoteIssueResult
	w.Must("alice", api.OpCertRemoteIssue, api.CertRemoteIssueParams{Name: "r1", CSR: remoteRequest(t, elliptic.P256())}, &second)
	if _, err := w.LinkCA.VerifyRemote(first.Cert.Serial, "airctl-remote-r1"); err == nil {
		t.Fatal("the certificate before is still admitted")
	}
	var list api.RemoteCertsResult
	w.Must("alice", api.OpCertRemoteList, api.Empty{}, &list)
	if len(list.Certs) != 2 || list.Certs[0].RevokedAt == 0 || list.Certs[1].Serial != second.Cert.Serial || list.Certs[1].RevokedAt != 0 {
		t.Fatalf("list %+v", list.Certs)
	}
	if err := w.As("bob", api.OpCertRemoteList, api.Empty{}, nil); Code(err) != api.CodeDenied {
		t.Fatalf("bob listed: %v", err)
	}
	if err := w.As("bob", api.OpCertRemoteRevoke, api.NameParams{Name: "r1"}, nil); Code(err) != api.CodeDenied {
		t.Fatalf("bob revoked: %v", err)
	}
	w.Must("alice", api.OpCertRemoteRevoke, api.NameParams{Name: "r1"}, nil)
	if _, err := w.LinkCA.VerifyRemote(second.Cert.Serial, "airctl-remote-r1"); err == nil {
		t.Fatal("a revoked certificate is admitted")
	}
	if err := w.As("alice", api.OpCertRemoteRevoke, api.NameParams{Name: "r1"}, nil); Code(err) != api.CodeNotFound {
		t.Fatalf("revoke with nothing current: %v", err)
	}
	for name, bad := range map[string]string{
		"P-384 key":     remoteRequest(t, elliptic.P384()),
		"broken":        strings.Replace(csr, "A", "B", 3),
		"not a request": "hello",
		"two requests":  csr + csr,
	} {
		if err := w.As("alice", api.OpCertRemoteIssue, api.CertRemoteIssueParams{Name: "r2", CSR: bad}, nil); err == nil {
			t.Errorf("%s: issued", name)
		}
	}
	if err := w.As("alice", api.OpCertRemoteIssue, api.CertRemoteIssueParams{Name: "Bad/Name", CSR: csr}, nil); Code(err) != api.CodeInvalid {
		t.Errorf("bad name: %v", err)
	}

	plain := New(t)
	if err := plain.As("alice", api.OpCertRemoteIssue, api.CertRemoteIssueParams{Name: "r1", CSR: csr}, nil); Code(err) != api.CodeUnsupported {
		t.Errorf("no link CA: %v", err)
	}
}
