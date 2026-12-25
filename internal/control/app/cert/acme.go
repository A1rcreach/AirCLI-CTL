package cert

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dcert "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/cert"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
)

const acmePendingPrefix = "pending:"

func isPendingACMEAccount(kid string) bool {
	return kid == "" || strings.HasPrefix(kid, acmePendingPrefix)
}

// ACME is how the module orders certificates: the client, the directory
// and contact from the control service's configuration (acme), the master
// key that seals the account key, and the challenge answers it serves.
type ACME struct {
	Client     port.ACME
	Directory  string
	Contact    []string
	Sealer     port.Sealer
	Challenges *Challenges
	regMu      sync.Mutex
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

func (m *Module) openACMEKey(dir string, sealed []byte) (*ecdsa.PrivateKey, error) {
	der, err := m.ACME.Sealer.Open(acmeBinding(dir), sealed)
	if err != nil {
		return nil, err
	}
	defer clear(der)
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fault.User(fault.Internal, "err.detail.cert.acme_account_key_ecdsa", nil, "the ACME account key is not ECDSA")
	}
	return ek, nil
}

func (m *Module) newACMEIntentID() (string, error) {
	gen := m.Env.IDs
	if gen == nil {
		clk := m.Env.Clock
		if clk == nil {
			clk = clock.System{}
		}
		gen = ids.Random{Clock: clk}
	}
	id := gen.New()
	if id == "" {
		return "", fault.User(fault.Internal, "err.detail.internal", nil, "empty ACME ceremony intent id")
	}
	return id, nil
}

// account runs the ACME registration Ceremony:
//  1. Read existing record. If confirmed, unseal and return it.
//  2. If absent, generate & seal the key and persist a local unique intent
//     placeholder ("pending:<id>") BEFORE calling the remote ACME directory.
//     If an existing pending intent is found (re-entry after an interrupted
//     registration or failed backfill), unseal and reuse that exact key so
//     RFC 8555 registration is idempotent and never orphans a remote account.
//  3. Call remote ACME Register. On failure of a fresh intent, explicitly
//     compensate by deleting the pending placeholder (leaving it intact on
//     re-entry so recovery remains possible).
//  4. Backfill the confirmed KID into durable storage. If backfill fails, the
//     sealed key stays durably preserved under the pending placeholder for
//     idempotent retry.
func (m *Module) account(c *module.Call) (*ecdsa.PrivateKey, port.ACMEAccount, error) {
	m.ACME.regMu.Lock()
	defer m.ACME.regMu.Unlock()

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
		return nil, port.ACMEAccount{}, err
	}
	if found && !isPendingACMEAccount(a.KID) {
		ek, err := m.openACMEKey(dir, a.Sealed)
		if err != nil {
			return nil, port.ACMEAccount{}, err
		}
		return ek, a, nil
	}

	var ek *ecdsa.PrivateKey
	var pending port.ACMEAccount
	freshIntent := false
	if found {
		// Re-entry: reuse the durably stored sealed key from the pending intent.
		ek, err = m.openACMEKey(dir, a.Sealed)
		if err != nil {
			return nil, port.ACMEAccount{}, err
		}
		pending = a
	} else {
		// Phase 1: Generate key, seal it, and persist local unique intent first.
		ek, err = ecdsa.GenerateKey(elliptic.P256(), nil)
		if err != nil {
			return nil, port.ACMEAccount{}, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(ek)
		if err != nil {
			return nil, port.ACMEAccount{}, err
		}
		sealed, sealErr := m.ACME.Sealer.Seal(acmeBinding(dir), der)
		clear(der)
		if sealErr != nil {
			return nil, port.ACMEAccount{}, sealErr
		}
		intentID, err := m.newACMEIntentID()
		if err != nil {
			return nil, port.ACMEAccount{}, err
		}
		pending = port.ACMEAccount{
			Directory: dir,
			KID:       acmePendingPrefix + intentID,
			Sealed:    sealed,
			CreatedAt: m.Env.Now().Unix(),
		}
		if err := m.Store.Write(port.Detached(c.Ctx), func(r Repo) error {
			return r.PutACMEAccount(pending)
		}); err != nil {
			return nil, port.ACMEAccount{}, err
		}
		freshIntent = true
	}

	// Phase 2: Remote ACME registration.
	kid, err := m.ACME.Client.Register(c.Ctx, dir, ek, m.ACME.Contact)
	if err != nil {
		if freshIntent && acmeRegisterPermanent(err) {
			// Only delete on a clear permanent refusal. Timeouts, network
			// errors and 5xx leave the pending row so the sealed key is
			// reused and the remote account (if created) is not orphaned.
			if delErr := m.Store.Write(port.Detached(context.WithoutCancel(c.Ctx)), func(r Repo) error {
				return r.DeleteACMEAccount(dir)
			}); delErr != nil {
				return nil, port.ACMEAccount{}, fmt.Errorf("ACME register: %w; pending cleanup failed (retryable): %w", err, delErr)
			}
		}
		return nil, port.ACMEAccount{}, fault.User(fault.CommandFailed, "err.detail.cert.acme_register", map[string]string{"detail": err.Error()}, "ACME register: %v", err)
	}
	if isPendingACMEAccount(kid) {
		return nil, port.ACMEAccount{}, fault.User(fault.CommandFailed, "err.detail.cert.acme_register", map[string]string{"detail": "empty or invalid account KID"}, "ACME register returned invalid KID %q", kid)
	}

	// Phase 3: Backfill confirmed KID. On failure, keep the pending row so the
	// sealed key is never lost and a retry recovers the exact remote account.
	confirmed := pending
	confirmed.KID = kid
	if err := m.Store.Write(port.Detached(context.WithoutCancel(c.Ctx)), func(r Repo) error {
		return r.PutACMEAccount(confirmed)
	}); err != nil {
		return nil, port.ACMEAccount{}, fmt.Errorf("confirm ACME account %s: %w", dir, err)
	}
	return ek, confirmed, nil
}

// acmeRegisterPermanent reports whether err is a clear permanent refusal
// from the ACME server (4xx other than 429). Transient failures (timeout,
// network, 5xx, 429) must keep the pending local key.
func acmeRegisterPermanent(err error) bool {
	if err == nil {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return false
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, soft := range []string{"timeout", "temporary", "connection reset", "connection refused", "i/o timeout", "tls handshake", "429", "503", "502", "500", "504"} {
		if strings.Contains(msg, soft) {
			return false
		}
	}
	// Explicit ACME client/account refusals (malformed contact, unauthorized, etc.).
	for _, hard := range []string{"400", "401", "403", "404", "malformed", "unauthorized", "rejected", "forbidden", "unsupported"} {
		if strings.Contains(msg, hard) {
			return true
		}
	}
	// Default: uncertain → keep pending.
	return false
}

// siteACME orders a certificate (source acme) for the given names.
func (m *Module) siteACME(c module.TypedCall[api.CertACMEParams]) (any, error) {
	p := c.Params
	return m.order(c.Call, p.Name, p.Domains)
}

// order orders name's certificate for domains: the host agent makes the key
// and CSR (private key stays on the host agent), the control service runs
// the ACME order and answers HTTP-01 challenges, and commits the issued chain.
func (m *Module) order(c *module.Call, name string, domains []string) (api.CertResult, error) {
	if m.ACME.Client == nil || m.ACME.Directory == "" {
		return api.CertResult{}, fault.User(fault.Unsupported, "err.detail.cert.no_acme_directory_configured_ctl_service", nil, "no ACME directory is configured in ctl-service")
	}
	if err := validName(name); err != nil {
		return api.CertResult{}, err
	}
	if err := api.CheckCertDomains(domains); err != nil {
		return api.CertResult{}, err
	}
	cur, _, err := m.siteCurrent(c, name)
	if err != nil {
		return api.CertResult{}, err
	}
	key, acct, err := m.account(c)
	if err != nil {
		return api.CertResult{}, err
	}
	kg, err := m.Machine.CertKeygen(c.Ctx, name, domains)
	if err != nil {
		return api.CertResult{}, err
	}
	b, _ := pem.Decode([]byte(kg.CSR))
	if b == nil || b.Type != "CERTIFICATE REQUEST" {
		return api.CertResult{}, fault.User(fault.Internal, "err.detail.cert.host_agent_s_certificate_request_pem", nil, "the host agent's certificate request is not PEM")
	}
	chain, err := m.ACME.Client.Issue(c.Ctx, m.ACME.Directory, key, acct.KID, domains, b.Bytes, m.ACME.Challenges)
	if err != nil {
		return api.CertResult{}, fault.User(fault.CommandFailed, "err.detail.cert.acme_issue", map[string]string{"detail": err.Error()}, "ACME issue: %v", err)
	}
	rec, err := parseChain(name, dcert.SourceACME, chain)
	if err != nil {
		return api.CertResult{}, err
	}
	if !slices.Equal(slices.Sorted(slices.Values(rec.Domains)), slices.Sorted(slices.Values(domains))) {
		return api.CertResult{}, fault.User(fault.Invalid, "err.detail.cert.issued_certificate_names_ordered", map[string]string{"names": fmt.Sprint(strings.Join(rec.Domains, " ")), "ordered": fmt.Sprint(strings.Join(domains, " "))}, "the issued certificate names %s, not the ordered %s", strings.Join(rec.Domains, " "), strings.Join(domains, " "))
	}
	payload, err := json.Marshal(api.CertInstall{Chain: chain, Handle: kg.Handle})
	if err != nil {
		return api.CertResult{}, err
	}
	st, err := m.commit(c, change{Put: &rec}, name, api.Step{Intent: api.IntentCertInstall, Target: name, Expect: cur.Digest(), Payload: payload})
	if err != nil {
		return api.CertResult{}, err
	}
	return api.CertResult{OpID: st.OpID, Cert: siteAPI(rec, false)}, nil
}
