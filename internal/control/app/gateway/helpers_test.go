package gateway

import (
	"errors"
	"reflect"
	"testing"

	dcert "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/cert"
	dgw "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/gateway"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

func TestCertNamesAndTargets(t *testing.T) {
	t.Parallel()
	sites := []dgw.Site{
		{Name: "a", Cert: "web"},
		{Name: "b", Cert: ""},
		{Name: "c", Cert: "api"},
		{Name: "d", Cert: "web"},
	}
	got := certNames(sites)
	if !reflect.DeepEqual(got, []string{"api", "web"}) {
		t.Fatalf("%v", got)
	}
	ps := []port.GatewayPlaced{
		{Name: "web", Current: port.GatewayCertRef{Target: "/p/web", LeafFingerprint: "0123456789abcdef0123456789abcdef"}},
		{Name: "api", Current: port.GatewayCertRef{}},
	}
	if !reflect.DeepEqual(targets(ps), []string{"/p/web.gen-0123456789ab"}) {
		t.Fatalf("%v", targets(ps))
	}
}

func TestSameRefsAndSites(t *testing.T) {
	t.Parallel()
	a := []port.GatewayPlaced{{Name: "web", Current: port.GatewayCertRef{Target: "t", Chain: "c"}}}
	b := []port.GatewayPlaced{{Name: "web", Current: port.GatewayCertRef{Target: "t", Chain: "c"}}}
	if !sameRefs(a, b) {
		t.Fatal("equal refs")
	}
	b[0].Current.Target = "other"
	if sameRefs(a, b) {
		t.Fatal("different refs")
	}
	s1 := []dgw.Site{{Name: "web", Cert: "web", Hosts: []string{"a.com"}, Routes: []dgw.Route{{Path: "/", Upstream: "http://127.0.0.1:1"}}}}
	s2 := []dgw.Site{{Name: "web", Cert: "web", Hosts: []string{"a.com"}, Routes: []dgw.Route{{Path: "/", Upstream: "http://127.0.0.1:1"}}}}
	if !sameSites(s1, s2) {
		t.Fatal("equal sites")
	}
	s2[0].Hosts = []string{"b.com"}
	if sameSites(s1, s2) {
		t.Fatal("different hosts")
	}
}

func TestKindOf(t *testing.T) {
	t.Parallel()
	if kindOf(fault.User(fault.Conflict, "err.detail.test", nil, "x")) != string(fault.Conflict) {
		t.Fatal("conflict")
	}
	if kindOf(errors.New("plain")) != string(fault.Internal) {
		t.Fatal("plain -> internal")
	}
}

func TestRefOfRejectsEmptyOrBadChain(t *testing.T) {
	t.Parallel()
	if _, err := refOf("/place", dcert.Cert{Name: "web"}); fault.KindOf(err) != fault.NotFound {
		t.Fatalf("empty chain: %v", err)
	}
	if _, err := refOf("/place", dcert.Cert{Name: "web", Chain: "not-pem"}); fault.KindOf(err) != fault.Invalid {
		t.Fatalf("bad chain: %v", err)
	}
}
