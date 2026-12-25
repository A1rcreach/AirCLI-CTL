package gateway

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dcert "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/cert"
	dgw "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/gateway"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/cfgver"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

// loadError is a failure of the load or of the health check after it
// (converge has already reported it: event and notification).
type loadError struct{ error }

func (e loadError) Unwrap() error { return e.error }

// converge makes sites what generation g of the gateway runs: every
// certificate they name is placed by the host agent (system.cert.place) under a new target,
// then the gateway loads the configuration rendered from the model and
// passes the health check. A certificate missing or not installed leaves
// everything alone (nothing placed, nothing loaded); a placement failure
// removes what it placed and loads nothing. A load or health check
// failure rolls back to what last passed (gateway_applied and the
// current placement of gateway_placed: placed again, loaded again,
// checked again) and alerts. Success records sites and the placement
// (the previous one is kept) and only then prunes the files of every
// other target.
type convergeOpts struct {
	expectRev *int
	expectSHA string
	source    string
	author    string
	note      string
	syncSites bool
}

func (m *Module) converge(ctx context.Context, g port.GatewayGeneration, sites []dgw.Site) error {
	return m.convergeWithVersion(ctx, g, sites, convergeOpts{
		source: api.ConfigSourceApply,
		author: "system",
	})
}

func (m *Module) convergeWithVersion(ctx context.Context, g port.GatewayGeneration, sites []dgw.Site, opts convergeOpts) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	// a handover may have made another generation current while this
	// waited (Gate commits under the same lock)
	if m.Process != nil {
		if cur, ok := m.Process.Current(); ok {
			g = cur
		}
	}
	h, err := m.Machine.Host(ctx)
	if err != nil {
		return err
	}
	if h.PlacementRoot == "" {
		return fault.User(fault.Unsupported, "err.detail.gateway.certificate_placement_is_not_configured", nil, "certificate placement is not configured (placement section of the host agent configuration)")
	}
	root := h.PlacementRoot
	var want, placed []port.GatewayPlaced
	var applied []dgw.Site
	var hasApplied bool
	if err := m.Store.Read(ctx, func(r Repo) error {
		if opts.expectRev != nil || opts.expectSHA != "" {
			cur, _, err := r.LatestConfigVersion(string(cfgver.DomainGateway), gatewayTarget, "")
			if err != nil {
				return err
			}
			expRev := -1
			if opts.expectRev != nil {
				expRev = *opts.expectRev
			}
			if mismatch := cfgver.CheckLock(cur.Revision, cur.SHA256, expRev, opts.expectSHA); mismatch != nil {
				return fault.User(fault.Conflict, "err.detail.gateway.config_version_conflict",
					map[string]string{"version": fmt.Sprint(mismatch.CurrentRevision), "expect": fmt.Sprint(mismatch.ExpectedRevision)},
					"gateway configuration version conflict: %v", mismatch)
			}
		}
		for _, name := range certNames(sites) {
			c, err := r.GetCert(name)
			if err != nil {
				return err
			}
			ref, err := refOf(root, c)
			if err != nil {
				return err
			}
			want = append(want, port.GatewayPlaced{Name: name, Current: ref})
		}
		if applied, hasApplied, err = r.Applied(); err != nil {
			return err
		}
		placed, err = r.ListPlaced()
		return err
	}); err != nil {
		return err
	}
	if err := m.attempt(ctx, g, root, sites, want); err != nil {
		var le loadError
		if !errors.As(err, &le) {
			m.prune(ctx, targets(placed))
			return fmt.Errorf("gateway: nothing loaded: %w", err)
		}
		return m.rollback(ctx, g, err, root, sites, want, applied, hasApplied, placed)
	}
	canonical := dgw.CanonicalText(sites)
	clean, _ := cfgver.Sanitize(cfgver.DomainGateway, canonical)
	sum := cfgver.Digest(clean)
	now := m.Env.Now().Unix()
	source := opts.source
	if source == "" {
		source = api.ConfigSourceApply
	}
	if err := m.Store.Write(ctx, func(r Repo) error {
		cur, hasCur, err := r.LatestConfigVersion(string(cfgver.DomainGateway), gatewayTarget, "")
		if err != nil {
			return err
		}
		if opts.expectRev != nil || opts.expectSHA != "" {
			expRev := -1
			if opts.expectRev != nil {
				expRev = *opts.expectRev
			}
			if mismatch := cfgver.CheckLock(cur.Revision, cur.SHA256, expRev, opts.expectSHA); mismatch != nil {
				return fault.User(fault.Conflict, "err.detail.gateway.config_version_conflict",
					map[string]string{"version": fmt.Sprint(mismatch.CurrentRevision), "expect": fmt.Sprint(mismatch.ExpectedRevision)},
					"gateway configuration version conflict: %v", mismatch)
			}
		}
		if opts.syncSites {
			existing, err := r.ListSites()
			if err != nil {
				return err
			}
			wantByName := map[string]bool{}
			for _, s := range sites {
				wantByName[s.Name] = true
			}
			for _, s := range existing {
				if !wantByName[s.Name] {
					if err := r.DeleteSite(s.Name); err != nil {
						return err
					}
				}
			}
			for _, s := range sites {
				if err := r.PutSite(s, now); err != nil {
					return err
				}
			}
		}
		if err := r.PutApplied(sites, want, now); err != nil {
			return err
		}
		if !hasCur || cur.SHA256 != sum || source == api.ConfigSourceRollback {
			if _, err := r.AddConfigVersion(port.ConfigVersion{
				Domain:    string(cfgver.DomainGateway),
				Target:    gatewayTarget,
				Text:      clean,
				SHA256:    sum,
				Size:      len(clean),
				Source:    source,
				Author:    opts.author,
				Note:      opts.note,
				CreatedAt: now,
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return fmt.Errorf("gateway: live config loaded, failed to persist applied state and version history: %w", err)
	}
	m.prune(ctx, targets(want))
	m.loaded(g)
	return nil
}

// attempt places refs and loads sites with them, then health-checks;
// a load or health check failure is a loadError.
func (m *Module) attempt(ctx context.Context, g port.GatewayGeneration, root string, sites []dgw.Site, refs []port.GatewayPlaced) error {
	p := port.GatewayPlacement{Root: root, Certs: map[string]port.GatewayCert{}}
	for _, r := range refs {
		c := r.Current
		res, err := m.Machine.CertPlace(ctx, api.CertPlaceParams{Target: c.Target, Chain: c.Chain,
			Key: api.SealedKeyRef{Cert: r.Name, Fingerprint: c.KeyFingerprint}})
		if err != nil {
			return fmt.Errorf("placing certificate %s: %w", r.Name, err)
		}
		if res.Fingerprint != c.LeafFingerprint {
			return fault.User(fault.Internal, "err.detail.gateway.placing_certificate_the_host_agent_wrote", map[string]string{"certificate": fmt.Sprint(r.Name), "leaf": fmt.Sprint(res.Fingerprint), "want": fmt.Sprint(c.LeafFingerprint)}, "placing certificate %s: the host agent wrote leaf %s, want %s", r.Name, res.Fingerprint, c.LeafFingerprint)
		}
		p.Certs[r.Name] = port.GatewayCert{Name: r.Name, Chain: res.Chain, Key: res.Key, Fingerprint: res.Fingerprint}
	}
	module.Crashpoint("ctl.gateway:placed")
	cfg := dgw.Config{Sites: sites, Console: m.Console}
	if err := m.Gateway.Load(ctx, g, cfg, p); err != nil {
		return loadError{fmt.Errorf("gateway load: %w", err)}
	}
	if err := m.Gateway.Verify(ctx, g, cfg, p); err != nil {
		return loadError{fmt.Errorf("gateway health check: %w", err)}
	}
	module.Crashpoint("ctl.gateway:loaded")
	return nil
}

// rollback reports a failed load (event gateway.load_failed) and goes
// back to what last passed (nothing applied yet: no site at all); the
// outcome is gateway.rolled_back or gateway.rollback_failed and an
// administrators' notification either way. Configuration and placement
// identical to what last passed have nothing to roll back to: the
// failure is reported as is.
func (m *Module) rollback(ctx context.Context, g port.GatewayGeneration, cause error, root string, sites []dgw.Site, want []port.GatewayPlaced,
	applied []dgw.Site, hasApplied bool, placed []port.GatewayPlaced) error {
	m.publish(ctx, api.EventGatewayLoadFailed, "gateway", kindOf(cause))
	var prev []port.GatewayPlaced
	for _, p := range placed {
		prev = append(prev, port.GatewayPlaced{Name: p.Name, Current: p.Current})
	}
	if hasApplied && sameSites(sites, applied) && sameRefs(want, prev) {
		m.notify(ctx, api.EventGatewayLoadFailed, dn.Error, "error", cause.Error(), "root", root)
		return cause
	}
	if err := m.attempt(ctx, g, root, applied, prev); err != nil {
		m.publish(ctx, api.EventGatewayRollbackFailed, "gateway", kindOf(err))
		m.notify(ctx, api.EventGatewayRollbackFailed, dn.Error, "error", cause.Error(), "rollback_error", err.Error(), "root", root)
		return loadError{fault.User(fault.KindOf(cause), "err.detail.gateway.rollback_configuration_last_passed_failed_too", nil, "%v; the rollback to the configuration that last passed failed too: %v", cause, err)}
	}
	m.prune(ctx, targets(prev))
	m.publish(ctx, api.EventGatewayRolledBack, "gateway", kindOf(cause))
	m.notify(ctx, api.EventGatewayRolledBack, dn.Warn, "error", cause.Error())
	return loadError{fault.User(fault.KindOf(cause), "err.detail.gateway.rolled_back_configuration_last_passed", nil, "%v; rolled back to the configuration that last passed", cause)}
}

// notify tells the administrators about a gateway topic; the catalog
// texts of the topic (notify.<topic>.title/.body) take the arguments
// (name, value pairs).
func (m *Module) notify(ctx context.Context, topic string, sev dn.Severity, kv ...string) {
	if m.Notifier == nil {
		return
	}
	if err := m.Notifier.Emit(ctx, dn.SignalFromDraft(dn.Draft{Topic: topic, Severity: sev, Subject: "gateway", Title: dn.T(api.NotifyTitle(topic)), Body: dn.T(api.NotifyBody(topic), kv...),
		Audience: dn.Audience{Kind: dn.Admins}, DedupeKey: topic}, "")); err != nil {
		m.logger().Error("gateway notification", "err", err)
	}
}

// prune has the host agent remove every placed file but keep's; a failure
// leaves stale files only (the next success prunes them).
func (m *Module) prune(ctx context.Context, keep []string) {
	if _, err := m.Machine.CertPrune(ctx, keep); err != nil {
		m.logger().Warn("gateway placement prune", "err", err)
	}
}

func kindOf(err error) string {
	if k := fault.KindOf(err); k != "" {
		return string(k)
	}
	return string(fault.Internal)
}

// certNames are the certificates sites name, sorted, each once.
func certNames(sites []dgw.Site) []string {
	var out []string
	for _, s := range sites {
		if s.Cert != "" && !slices.Contains(out, s.Cert) {
			out = append(out, s.Cert)
		}
	}
	slices.Sort(out)
	return out
}

func targets(ps []port.GatewayPlaced) []string {
	out := []string{}
	for _, p := range ps {
		if p.Current.Target != "" && len(p.Current.LeafFingerprint) >= 12 {
			out = append(out, p.Current.Target+".gen-"+p.Current.LeafFingerprint[:12])
		}
	}
	return out
}

// refOf is where certificate c is placed and what it is: the target
// <root>/<name>-<first 16 hex of the chain's sha256> (a new chain, a new
// target: the files the gateway runs with are never overwritten), the
// sha256 of the leaf's public key (the host agent's reference of the sealed
// key) and of the leaf.
func refOf(root string, c dcert.Cert) (port.GatewayCertRef, error) {
	if c.Chain == "" {
		return port.GatewayCertRef{}, fault.User(fault.NotFound, "err.detail.gateway.certificate_has_no_installed_chain", map[string]string{"certificate": fmt.Sprint(c.Name)}, "certificate %s has no installed chain", c.Name)
	}
	b, _ := pem.Decode([]byte(c.Chain))
	if b == nil || b.Type != "CERTIFICATE" {
		return port.GatewayCertRef{}, fault.User(fault.Invalid, "err.detail.gateway.certificate_chain_start_certificate", map[string]string{"certificate": fmt.Sprint(c.Name)}, "certificate %s: the chain does not start with a certificate", c.Name)
	}
	leaf, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return port.GatewayCertRef{}, fault.User(fault.Invalid, "err.detail.gateway.certificate", map[string]string{"certificate": fmt.Sprint(c.Name)}, "certificate %s: %v", c.Name, err)
	}
	return port.GatewayCertRef{Target: root + "/" + c.Name + "-" + c.Digest()[:16], Chain: c.Chain,
		KeyFingerprint: sha256hex.Sum(leaf.RawSubjectPublicKeyInfo), LeafFingerprint: sha256hex.Sum(leaf.Raw)}, nil
}

func sameRefs(a, b []port.GatewayPlaced) bool {
	return slices.EqualFunc(a, b, func(x, y port.GatewayPlaced) bool { return x.Name == y.Name && x.Current == y.Current })
}

func sameSites(a, b []dgw.Site) bool {
	return slices.EqualFunc(a, b, func(x, y dgw.Site) bool {
		return x.Name == y.Name && x.Cert == y.Cert && strings.Join(x.Hosts, ",") == strings.Join(y.Hosts, ",") && slices.Equal(x.Routes, y.Routes)
	})
}
