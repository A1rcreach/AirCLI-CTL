// Package fakeacme is a minimal RFC 8555 server for tests: directory,
// nonces, accounts, orders with HTTP-01 authorizations it validates by
// fetching the key authorization (Resolve maps a domain to the address
// to fetch from), finalization with its own CA, certificate download.
// It never reaches the network beyond Resolve's addresses. Signatures are
// not verified: it checks the protocol a client speaks, not its crypto.
package fakeacme

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"time"
)

// Server is the fake ACME server.
type Server struct {
	URL string
	// Resolve is the host:port HTTP-01 validation of domain fetches from.
	Resolve func(domain string) string
	// Lifetime of issued certificates (default 90 days).
	Lifetime time.Duration
	// Fetches logs every validation request (domain token -> status).
	Fetches []string
	// Orders counts the orders placed; Refuse makes new orders fail
	// (rejectedIdentifier; not retried by the client).
	Orders int
	Refuse bool
	// BeforeFinalize, when set, runs as an order is finalized (before the
	// certificate is signed): a test restarts the host agent there.
	BeforeFinalize func()

	srv    *httptest.Server
	ca     *x509.Certificate
	caKey  *ecdsa.PrivateKey
	caPEM  []byte
	mu     sync.Mutex
	n      int
	accts  map[string]string // kid -> JWK thumbprint
	orders map[string]*order
	authzs map[string]*authz
}

type order struct {
	status  string
	domains []string
	authz   []string
	chain   []byte
}

type authz struct {
	status, domain, token, order, thumb string
}

// New starts a server; Close stops it.
func New() *Server {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), nil)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fake acme ca"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(10 * 365 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(nil, tmpl, tmpl, k.Public(), k)
	ca, _ := x509.ParseCertificate(der)
	s := &Server{ca: ca, caKey: k, caPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		accts: map[string]string{}, orders: map[string]*order{}, authzs: map[string]*authz{}}
	s.srv = httptest.NewServer(http.HandlerFunc(s.serve))
	s.URL = s.srv.URL
	return s
}

// Close stops the server.
func (s *Server) Close() { s.srv.Close() }

// Directory is the directory URL.
func (s *Server) Directory() string { return s.URL + "/directory" }

// CA is the PEM certificate of the issuing CA.
func (s *Server) CA() []byte { return s.caPEM }

func (s *Server) next() string {
	s.n++
	return fmt.Sprint(s.n)
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func problem(w http.ResponseWriter, code int, typ, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"type": "urn:ietf:params:acme:error:" + typ, "detail": detail})
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// jws is a flattened JWS request: its protected header and payload.
type jws struct {
	Alg   string          `json:"alg"`
	Nonce string          `json:"nonce"`
	URL   string          `json:"url"`
	KID   string          `json:"kid"`
	JWK   json.RawMessage `json:"jwk"`
	body  []byte
}

func readJWS(r *http.Request) (jws, error) {
	var raw struct{ Protected, Payload, Signature string }
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&raw); err != nil {
		return jws{}, err
	}
	var j jws
	ph, err := base64.RawURLEncoding.DecodeString(raw.Protected)
	if err != nil {
		return j, err
	}
	if err := json.Unmarshal(ph, &j); err != nil {
		return j, err
	}
	if j.Nonce == "" || j.URL != s0(r) {
		return j, fmt.Errorf("protected header: nonce %q, url %q", j.Nonce, j.URL)
	}
	j.body, err = base64.RawURLEncoding.DecodeString(raw.Payload)
	return j, err
}

// s0 is the URL the request was sent to.
func s0(r *http.Request) string { return "http://" + r.Host + r.URL.Path }

// thumbprint is the RFC 7638 thumbprint of an EC JWK.
func thumbprint(jwk json.RawMessage) (string, error) {
	var k struct{ Crv, Kty, X, Y string }
	if err := json.Unmarshal(jwk, &k); err != nil || k.Kty != "EC" {
		return "", fmt.Errorf("account key: want an EC JWK")
	}
	h := sha256.Sum256([]byte(fmt.Sprintf(`{"crv":"%s","kty":"EC","x":"%s","y":"%s"}`, k.Crv, k.X, k.Y)))
	return b64(h[:]), nil
}

func (s *Server) orderJSON(id string, o *order) map[string]any {
	ids := []map[string]string{}
	for _, d := range o.domains {
		ids = append(ids, map[string]string{"type": "dns", "value": d})
	}
	out := map[string]any{"status": o.status, "identifiers": ids, "authorizations": o.authz, "finalize": s.URL + "/finalize/" + id,
		"expires": time.Now().Add(time.Hour).Format(time.RFC3339)}
	if o.status == "valid" {
		out["certificate"] = s.URL + "/cert/" + id
	}
	return out
}

func (s *Server) authzJSON(id string, a *authz) map[string]any {
	return map[string]any{"status": a.status, "identifier": map[string]string{"type": "dns", "value": a.domain},
		"expires":    time.Now().Add(time.Hour).Format(time.RFC3339),
		"challenges": []map[string]any{{"type": "http-01", "url": s.URL + "/chal/" + id, "token": a.token, "status": a.status}}}
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	w.Header().Set("Replay-Nonce", "n"+s.next())
	s.mu.Unlock()
	w.Header().Set("Cache-Control", "no-store")
	p := r.URL.Path
	if p == "/directory" {
		reply(w, 200, map[string]string{"newNonce": s.URL + "/nonce", "newAccount": s.URL + "/new-account", "newOrder": s.URL + "/new-order",
			"revokeCert": s.URL + "/revoke", "keyChange": s.URL + "/key-change"})
		return
	}
	if p == "/nonce" {
		w.WriteHeader(http.StatusOK)
		return
	}
	if r.Method != http.MethodPost {
		problem(w, 405, "malformed", "POST only")
		return
	}
	j, err := readJWS(r)
	if err != nil {
		problem(w, 400, "malformed", err.Error())
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if p == "/new-account" {
		th, err := thumbprint(j.JWK)
		if err != nil {
			problem(w, 400, "malformed", err.Error())
			return
		}
		for kid, t := range s.accts {
			if t == th {
				w.Header().Set("Location", kid)
				reply(w, 200, map[string]any{"status": "valid"})
				return
			}
		}
		kid := s.URL + "/acct/" + s.next()
		s.accts[kid] = th
		w.Header().Set("Location", kid)
		reply(w, 201, map[string]any{"status": "valid"})
		return
	}
	thumb, ok := s.accts[j.KID]
	if !ok {
		problem(w, 401, "accountDoesNotExist", "unknown kid")
		return
	}
	kind, id, _ := strings.Cut(strings.TrimPrefix(p, "/"), "/")
	switch kind {
	case "new-order":
		if s.Refuse {
			problem(w, 403, "rejectedIdentifier", "the order is refused")
			return
		}
		s.Orders++
		var req struct {
			Identifiers []struct{ Type, Value string }
		}
		if err := json.Unmarshal(j.body, &req); err != nil || len(req.Identifiers) == 0 {
			problem(w, 400, "malformed", "identifiers")
			return
		}
		oid := s.next()
		o := &order{status: "pending"}
		for _, x := range req.Identifiers {
			aid := s.next()
			s.authzs[aid] = &authz{status: "pending", domain: x.Value, token: "tok" + aid + "x" + oid, order: oid, thumb: thumb}
			o.domains = append(o.domains, x.Value)
			o.authz = append(o.authz, s.URL+"/authz/"+aid)
		}
		s.orders[oid] = o
		w.Header().Set("Location", s.URL+"/order/"+oid)
		reply(w, 201, s.orderJSON(oid, o))
	case "order":
		o, ok := s.orders[id]
		if !ok {
			problem(w, 404, "malformed", "no order")
			return
		}
		reply(w, 200, s.orderJSON(id, o))
	case "authz":
		a, ok := s.authzs[id]
		if !ok {
			problem(w, 404, "malformed", "no authorization")
			return
		}
		reply(w, 200, s.authzJSON(id, a))
	case "chal":
		a, ok := s.authzs[id]
		if !ok {
			problem(w, 404, "malformed", "no challenge")
			return
		}
		if a.status == "pending" {
			a.status = "invalid"
			if s.validate(a) {
				a.status = "valid"
			}
			o := s.orders[a.order]
			ready := true
			for _, u := range o.authz {
				if s.authzs[u[strings.LastIndex(u, "/")+1:]].status != "valid" {
					ready = false
				}
			}
			if a.status == "invalid" {
				o.status = "invalid"
			} else if ready {
				o.status = "ready"
			}
		}
		reply(w, 200, map[string]any{"type": "http-01", "url": s.URL + "/chal/" + id, "token": a.token, "status": a.status})
	case "finalize":
		if s.BeforeFinalize != nil {
			s.BeforeFinalize()
		}
		o, ok := s.orders[id]
		if !ok || o.status != "ready" {
			problem(w, 403, "orderNotReady", "order not ready")
			return
		}
		var req struct{ CSR string }
		der, err := func() ([]byte, error) {
			if err := json.Unmarshal(j.body, &req); err != nil {
				return nil, err
			}
			return base64.RawURLEncoding.DecodeString(req.CSR)
		}()
		csr, cerr := x509.ParseCertificateRequest(der)
		if err != nil || cerr != nil || csr.CheckSignature() != nil {
			problem(w, 400, "badCSR", "the request does not parse or verify")
			return
		}
		want, got := slices.Sorted(slices.Values(o.domains)), slices.Sorted(slices.Values(csr.DNSNames))
		if !slices.Equal(want, got) {
			problem(w, 400, "badCSR", "names differ from the order")
			return
		}
		life := s.Lifetime
		if life == 0 {
			life = 90 * 24 * time.Hour
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(s.n) + 100), Subject: pkix.Name{CommonName: got[0]}, DNSNames: got,
			NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(life), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		cert, err := x509.CreateCertificate(nil, leaf, s.ca, csr.PublicKey, s.caKey)
		if err != nil {
			problem(w, 500, "serverInternal", err.Error())
			return
		}
		o.chain = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}), s.caPEM...)
		o.status = "valid"
		w.Header().Set("Location", s.URL+"/order/"+id)
		reply(w, 200, s.orderJSON(id, o))
	case "cert":
		o, ok := s.orders[id]
		if !ok || o.status != "valid" {
			problem(w, 404, "malformed", "no certificate")
			return
		}
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = w.Write(o.chain)
	default:
		problem(w, 404, "malformed", "unknown resource")
	}
}

// validate fetches the key authorization from the domain's address.
func (s *Server) validate(a *authz) bool {
	if s.Resolve == nil {
		return false
	}
	req, _ := http.NewRequest(http.MethodGet, "http://"+s.Resolve(a.domain)+"/.well-known/acme-challenge/"+a.token, nil)
	req.Host = a.domain
	res, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		s.Fetches = append(s.Fetches, a.domain+" "+a.token+" error")
		return false
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
	s.Fetches = append(s.Fetches, fmt.Sprintf("%s %s %d", a.domain, a.token, res.StatusCode))
	return res.StatusCode == 200 && strings.TrimSpace(string(b)) == a.token+"."+a.thumb
}
