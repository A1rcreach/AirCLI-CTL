package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"crypto/x509/pkix"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakeacme"
)

type tokens struct {
	mu sync.Mutex
	m  map[string]string
}

func (t *tokens) Put(k, v string) { t.mu.Lock(); t.m[k] = v; t.mu.Unlock() }
func (t *tokens) Remove(k string) { t.mu.Lock(); delete(t.m, k); t.mu.Unlock() }

// The client registers and issues against the fake server, answering the
// HTTP-01 challenge; a wrong answer fails the order.
func TestIssueAgainstFakeServer(t *testing.T) {
	tk := &tokens{m: map[string]string{}}
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tk.mu.Lock()
		v, ok := tk.m[strings.TrimPrefix(r.URL.Path, "/.well-known/acme-challenge/")]
		tk.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(v))
	}))
	defer web.Close()
	fs := fakeacme.New()
	defer fs.Close()
	fs.Resolve = func(string) string { return strings.TrimPrefix(web.URL, "http://") }
	acct, _ := ecdsa.GenerateKey(elliptic.P256(), nil)
	c := Client{}
	kid, err := c.Register(context.Background(), fs.Directory(), acct, nil)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), nil)
	csr, _ := x509.CreateCertificateRequest(nil, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "a.example.org"}, DNSNames: []string{"a.example.org"}}, k)
	chain, err := c.Issue(context.Background(), fs.Directory(), acct, kid, []string{"a.example.org"}, csr, tk)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(chain, "BEGIN CERTIFICATE") != 2 || len(tk.m) != 0 {
		t.Fatalf("chain %q tokens %v", chain, tk.m)
	}
	fs.Resolve = func(string) string { return "127.0.0.1:1" }
	if _, err := c.Issue(context.Background(), fs.Directory(), acct, kid, []string{"a.example.org"}, csr, tk); err == nil {
		t.Fatal("an unanswered challenge issued")
	}
}
