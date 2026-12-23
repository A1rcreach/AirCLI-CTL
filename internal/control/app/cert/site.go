package cert

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dcert "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/cert"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/gateway"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

// Repo is the site certificates' view of a transaction: their records
// and the gateway sites that name them.
type Repo interface {
	port.CertRepo
	port.ACMERepo
	port.PendingRepo
	port.EventRepo
	ListSites() ([]gateway.Site, error)
}

func siteAPI(c dcert.Cert, chain bool) api.SiteCert {
	out := api.SiteCert{Name: c.Name, Source: c.Source, Kind: leafKind(c.Chain), Domains: c.Domains, Issuer: c.Issuer, NotBefore: c.NotBefore, NotAfter: c.NotAfter, Fingerprint: c.Fingerprint}
	if chain {
		out.Chain = c.Chain
	}
	return out
}

func (m *Module) siteList(c module.TypedCall[api.Empty]) (any, error) {
	res := api.CertListResult{Certs: []api.SiteCert{}}
	err := m.Store.Read(c.Ctx, func(r Repo) error {
		all, err := r.ListCerts()
		for _, x := range all {
			res.Certs = append(res.Certs, siteAPI(x, false))
		}
		return err
	})
	return res, err
}

func (m *Module) siteShow(c module.TypedCall[api.NameParams]) (any, error) {
	name := c.Params.Name
	var out dcert.Cert
	err := m.Store.Read(c.Ctx, func(r Repo) error {
		var err error
		out, err = r.GetCert(name)
		return err
	})
	if err != nil {
		return nil, err
	}
	return siteAPI(out, true), nil
}

// current is name's record (ok false: none).
func (m *Module) siteCurrent(c *module.Call, name string) (dcert.Cert, bool, error) {
	var cur dcert.Cert
	found := false
	err := m.Store.Read(c.Ctx, func(r Repo) error {
		var err error
		cur, err = r.GetCert(name)
		if fault.KindOf(err) == fault.NotFound {
			return nil
		}
		found = err == nil
		return err
	})
	return cur, found, err
}

// Kind is the pending change kind of the site certificates.
const Kind = "cert"

// change is the pending change of a site certificate request: the record
// to put (with a newly registered ACME account) or the name to delete.
// The plan's commit applies it (Finish), so a control service that dies
// between the two applies it when it settles the request.
type change struct {
	Put     *dcert.Cert       `json:"put,omitempty"`
	Account *port.ACMEAccount `json:"account,omitempty"`
	Delete  string            `json:"delete,omitempty"`
}

// commit sends the request's plan and commits ch once it is committed.
func (m *Module) commit(c *module.Call, ch change, name string, steps ...api.Step) (api.PlanStatus, error) {
	data, err := json.Marshal(ch)
	if err != nil {
		return api.PlanStatus{}, err
	}
	return m.Planner.Change(c, m, Kind, data, "cert-"+name, 0, steps...)
}

// Finish commits a pending change after its plan committed, and deletes
// the pending record in the same transaction. A change already finished
// is not applied again.
func (m *Module) Finish(ctx context.Context, requestID string, data []byte) error {
	var ch change
	if err := jsonstrict.Decode(data, &ch); err != nil {
		return err
	}
	installed := ""
	if err := m.Store.Write(ctx, func(r Repo) error {
		if _, err := r.GetPending(requestID); errors.Is(err, fault.NotFound) {
			return nil
		} else if err != nil {
			return err
		}
		if ch.Account != nil {
			if err := r.PutACMEAccount(*ch.Account); err != nil {
				return err
			}
		}
		if ch.Put != nil {
			if err := r.PutCert(*ch.Put, m.Env.Now().Unix()); err != nil {
				return err
			}
			installed = ch.Put.Name
		}
		if ch.Delete != "" {
			if err := r.DeleteCert(ch.Delete); err != nil {
				return err
			}
		}
		return r.DeletePending(requestID)
	}); err != nil {
		return err
	}
	if installed != "" && m.Changed != nil {
		m.Changed.CertChanged(installed)
	}
	return nil
}

// siteImport hands the key to the host agent (cert.key.import: unix link
// only, redacted before anything is persisted) and installs the chain in
// the same plan, then stores the public record. The key is dropped when
// the request ends; it is never in ctl.db.
func (m *Module) siteImport(c module.TypedCall[api.CertImportParams]) (any, error) {
	p := c.Params
	defer clear(p.Key)
	rec, err := parseChain(p.Name, dcert.SourceImport, p.Chain)
	if err != nil {
		return nil, err
	}
	if len(p.Key) == 0 {
		return nil, fault.User(fault.Invalid, "err.detail.cert.import_needs_the_private_key", nil, "cert import needs the private key")
	}
	cur, _, err := m.siteCurrent(c.Call, p.Name)
	if err != nil {
		return nil, err
	}
	key, err := json.Marshal(api.CertKeyImport{Key: p.Key})
	if err != nil {
		return nil, err
	}
	defer clear(key)
	install, err := json.Marshal(api.CertInstall{Chain: p.Chain})
	if err != nil {
		return nil, err
	}
	st, err := m.commit(c.Call, change{Put: &rec}, p.Name,
		api.Step{Intent: api.IntentCertKeyImport, Target: p.Name, Payload: key},
		api.Step{Intent: api.IntentCertInstall, Target: p.Name, Expect: cur.Digest(), Payload: install})
	if err != nil {
		return nil, err
	}
	return api.CertResult{OpID: st.OpID, Cert: siteAPI(rec, false)}, nil
}

// siteDelete refuses a certificate a gateway site names, removes the
// host agent's files (cert.remove) and then the record.
func (m *Module) siteDelete(c module.TypedCall[api.NameParams]) (any, error) {
	name := c.Params.Name
	if err := validName(name); err != nil {
		return nil, err
	}
	data, err := json.Marshal(change{Delete: name})
	if err != nil {
		return nil, err
	}
	// the reference check and the pending deletion are one transaction:
	// the host agent does not know the sites, this is the only check
	if err := m.Planner.Begin(c.Call); err != nil {
		return nil, err
	}
	err = m.Store.Write(c.Ctx, func(r Repo) error {
		if _, err := r.GetCert(name); err != nil {
			return err
		}
		sites, err := r.ListSites()
		if err != nil {
			return err
		}
		var users []string
		for _, s := range sites {
			if s.Cert == name {
				users = append(users, s.Name)
			}
		}
		if len(users) > 0 {
			slices.Sort(users)
			return fault.User(fault.Conflict, "err.detail.cert.certificate_used_gateway_site_s", map[string]string{"certificate": fmt.Sprint(name), "value": fmt.Sprint(users)}, "certificate %s is used by gateway site(s) %v", name, users)
		}
		return r.PutPending(m.Planner.Pend(c.Call, Kind, data))
	})
	if err != nil {
		return nil, err
	}
	st, err := m.Planner.Recorded(c.Call, m, Kind, data, "cert-"+name, 0, api.Step{Intent: api.IntentCertRemove, Target: name})
	if err != nil {
		return nil, err
	}
	return api.OpResult{OpID: st.OpID, Text: api.Result("result.cert.deleted", "name", name)}, nil
}

// ValidName checks a certificate name.
func validName(name string) error {
	if !api.SiteCertName.MatchString(name) {
		return fault.User(fault.Invalid, "err.detail.cert.certificate_name_lower_case_letter_lower", map[string]string{"name": fmt.Sprint(name)}, "certificate name %q: a lower-case letter, then lower-case letters, digits and -, at most 27", name)
	}
	return nil
}

// Parse makes the record of a PEM chain (leaf first, certificates only):
// its names are the leaf's DNS names.
func parseChain(name, source, chain string) (dcert.Cert, error) {
	if err := validName(name); err != nil {
		return dcert.Cert{}, err
	}
	if len(chain) > api.CertMaxChain {
		return dcert.Cert{}, fault.User(fault.Invalid, "err.detail.cert.chain_exceeds_bytes", map[string]string{"exceeds": fmt.Sprint(api.CertMaxChain)}, "the chain exceeds %d bytes", api.CertMaxChain)
	}
	var certs []*x509.Certificate
	rest := []byte(chain)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return dcert.Cert{}, fault.User(fault.Invalid, "err.detail.cert.chain_holds_block_certificates_key_goes", map[string]string{"value": fmt.Sprint(b.Type)}, "the chain holds a %q block (certificates only; the key goes separately)", b.Type)
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return dcert.Cert{}, fault.User(fault.Invalid, "err.detail.cert.chain_parse", nil, "the chain does not parse: %v", err)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 || strings.TrimSpace(string(rest)) != "" {
		return dcert.Cert{}, fault.User(fault.Invalid, "err.detail.cert.chain_pem_certificates_leaf_first", nil, "the chain must be PEM certificates, leaf first")
	}
	leaf := certs[0]
	if err := api.CheckCertDomains(leaf.DNSNames); err != nil {
		return dcert.Cert{}, err
	}
	return dcert.Cert{Name: name, Source: source, Domains: leaf.DNSNames, Issuer: leaf.Issuer.CommonName,
		NotBefore: leaf.NotBefore.Unix(), NotAfter: leaf.NotAfter.Unix(), Fingerprint: sha256hex.Sum(leaf.Raw), Chain: chain}, nil
}

// leafKind names the key of a chain's leaf (api.SiteCert.Kind).
func leafKind(chain string) string {
	b, _ := pem.Decode([]byte(chain))
	if b == nil {
		return "unknown"
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return "unknown"
	}
	switch k := c.PublicKey.(type) {
	case *ecdsa.PublicKey:
		return "ecdsa-" + strings.ToLower(strings.ReplaceAll(k.Curve.Params().Name, "-", ""))
	case *rsa.PublicKey:
		return "rsa-" + strconv.Itoa(k.N.BitLen())
	case ed25519.PublicKey:
		return "ed25519"
	}
	return "unknown"
}
