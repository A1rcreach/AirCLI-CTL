package cert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dcert "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/cert"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// ACME is how the module orders certificates: the client, the directory
// and contact from the control service's configuration (acme), the master
// key that seals the account key, and the challenge answers it serves.
type ACME struct {
	Client     port.ACME
	Directory  string
	Contact    []string
	Sealer     port.Sealer
	Challenges *Challenges
}

// Challenges are the HTTP-01 key authorizations of the orders in
// progress, by token: the control service answers
// /.well-known/acme-challenge/<token> from here (no session, nothing
// else); a token is gone when its order step ends.
type Challenges struct {
	mu sync.Mutex
	m  map[string]string
}

// Put adds a token's answer while its challenge is in progress.
func (c *Challenges) Put(token, keyAuth string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]string{}
	}
	c.m[token] = keyAuth
}

// Remove drops a token when its challenge step ends.
func (c *Challenges) Remove(token string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.m, token)
}

// Answer is the key authorization of a token in progress.
func (c *Challenges) Answer(token string) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.m[token]
	return v, ok
}

func acmeBinding(dir string) port.Binding {
	return port.Binding{Table: "acme_accounts", Row: dir, Purpose: "acme-account"}
}

// account is the directory's account key and record (new: not stored
// yet; the request's one write transaction stores it).
func (m *Module) account(c *module.Call) (*ecdsa.PrivateKey, port.ACMEAccount, bool, error) {
	dir := m.ACME.Directory
	var a port.ACMEAccount
	found := false
	err := m.Store.Read(c.Ctx, func(r Repo) error {
		var err error
		a, err = r.GetACMEAccount(dir)
		if fault.KindOf(err) == fault.NotFound {
			return nil
		}
		found = err == nil
		return err
	})
	if err != nil {
		return nil, a, false, err
	}
	if found {
		der, err := m.ACME.Sealer.Open(acmeBinding(dir), a.Sealed)
		if err != nil {
			return nil, a, false, err
		}
		defer clear(der)
		k, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			return nil, a, false, err
		}
		ek, ok := k.(*ecdsa.PrivateKey)
		if !ok {
			return nil, a, false, fault.User(fault.Internal, "err.detail.cert.acme_account_key_ecdsa", nil, "the ACME account key is not ECDSA")
		}
		return ek, a, false, nil
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), nil)
	if err != nil {
		return nil, a, false, err
	}
	kid, err := m.ACME.Client.Register(c.Ctx, dir, k, m.ACME.Contact)
	if err != nil {
		return nil, a, false, fault.User(fault.CommandFailed, "err.detail.cert.acme_register", map[string]string{"detail": err.Error()}, "ACME register: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, a, false, err
	}
	defer clear(der)
	sealed, err := m.ACME.Sealer.Seal(acmeBinding(dir), der)
	if err != nil {
		return nil, a, false, err
	}
	return k, port.ACMEAccount{Directory: dir, KID: kid, Sealed: sealed, CreatedAt: m.Env.Now().Unix()}, true, nil
}

// siteACME orders a certificate (source acme) for the given names.
func (m *Module) siteACME(c module.TypedCall[api.CertACMEParams]) (any, error) {
	p := c.Params
	return m.order(c.Call, p.Name, p.Domains)
}

// order orders name's certificate for domains: the host agent makes the key
// (memory only) and the request, the ACME client orders and answers the
// challenges, and the chain is installed with that key in the request's
// one plan; the record (and a newly registered account) is its pending
// change, applied when the plan commits.
func (m *Module) order(c *module.Call, name string, domains []string) (any, error) {
	if m.ACME.Client == nil || m.ACME.Directory == "" {
		return nil, fault.User(fault.Unsupported, "err.detail.cert.no_acme_directory_configured_ctl_service", nil, "no ACME directory configured (ctl-service acme.directory)")
	}
	if err := validName(name); err != nil {
		return nil, err
	}
	if err := api.CheckCertDomains(domains); err != nil {
		return nil, err
	}
	cur, _, err := m.siteCurrent(c, name)
	if err != nil {
		return nil, err
	}
	key, acct, newAcct, err := m.account(c)
	if err != nil {
		return nil, err
	}
	kg, err := m.Machine.CertKeygen(c.Ctx, name, domains)
	if err != nil {
		return nil, err
	}
	b, _ := pem.Decode([]byte(kg.CSR))
	if b == nil || b.Type != "CERTIFICATE REQUEST" {
		return nil, fault.User(fault.Internal, "err.detail.cert.host_agent_s_certificate_request_pem", nil, "the host agent's certificate request is not PEM")
	}
	chain, err := m.ACME.Client.Issue(c.Ctx, m.ACME.Directory, key, acct.KID, domains, b.Bytes, m.ACME.Challenges)
	if err != nil {
		return nil, fault.User(fault.CommandFailed, "err.detail.cert.acme_issue", map[string]string{"detail": err.Error()}, "ACME issue: %v", err)
	}
	rec, err := parseChain(name, dcert.SourceACME, chain)
	if err != nil {
		return nil, err
	}
	if !slices.Equal(slices.Sorted(slices.Values(rec.Domains)), slices.Sorted(slices.Values(domains))) {
		return nil, fault.User(fault.Invalid, "err.detail.cert.issued_certificate_names_ordered", map[string]string{"names": fmt.Sprint(strings.Join(rec.Domains, " ")), "ordered": fmt.Sprint(strings.Join(domains, " "))}, "the issued certificate names %s, not the ordered %s", strings.Join(rec.Domains, " "), strings.Join(domains, " "))
	}
	payload, err := json.Marshal(api.CertInstall{Chain: chain, Handle: kg.Handle})
	if err != nil {
		return nil, err
	}
	ch := change{Put: &rec}
	if newAcct {
		ch.Account = &acct
	}
	st, err := m.commit(c, ch, name, api.Step{Intent: api.IntentCertInstall, Target: name, Expect: cur.Digest(), Payload: payload})
	if err != nil {
		return nil, err
	}
	return api.CertResult{OpID: st.OpID, Cert: siteAPI(rec, false)}, nil
}
