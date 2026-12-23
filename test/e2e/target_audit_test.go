package e2e_test

import (
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// Site and certificate operations audit the object they act on, so the
// audit narrows to one site or one certificate by target.
func TestSiteAndCertTargets(t *testing.T) {
	t.Parallel()
	w, _ := renewWorld(t)
	w.Must("alice", api.OpGatewaySiteSet, api.GatewaySiteSetParams{Site: api.GatewaySite{Name: "aud", Hosts: []string{"aud.example.org"},
		Routes: []api.GatewayRoute{{Path: "/", Upstream: "127.0.0.1:3000"}}}}, nil)
	w.Must("alice", api.OpCertACME, api.CertACMEParams{Name: "web", Domains: []string{"web.example.org"}}, nil)
	w.Must("alice", api.OpCertShow, api.NameParams{Name: "web"}, nil)
	w.Must("alice", api.OpGatewaySiteDelete, api.NameParams{Name: "aud"}, nil)
	w.Must("alice", api.OpCertList, api.Empty{}, nil)
	for target, want := range map[string][]string{
		"site:aud": {string(api.OpGatewaySiteSet), string(api.OpGatewaySiteDelete)},
		"cert:web": {string(api.OpCertACME), string(api.OpCertShow)},
		"cert":     {string(api.OpCertList)},
	} {
		seen := map[string]bool{}
		for _, r := range w.AuthzAudit("alice", api.AuditQuery{Target: target, Limit: api.AuditPageMax}) {
			if r.Target != target {
				t.Errorf("%s: record of %s", target, r.Target)
			}
			seen[r.Op] = true
		}
		for _, op := range want {
			if !seen[op] {
				t.Errorf("%s: no record of %s (%v)", target, op, seen)
			}
		}
	}
}
