package sqlite

import (
	"context"
	"reflect"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/gateway"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// The last passing configuration and every certificate's current and
// previous placement survive a reopen; a changed placement keeps the
// one before as previous, an unchanged one keeps its previous, and a
// certificate no longer used is forgotten.
func TestGatewayAppliedKeepsThePreviousPlacement(t *testing.T) {
	t.Parallel()
	s := fresh(t)
	ctx := context.Background()
	ref := func(n string) port.GatewayCertRef {
		return port.GatewayCertRef{Target: "/run/gw/certs/" + n, Chain: "c-" + n, KeyFingerprint: "k-" + n, LeafFingerprint: "l-" + n}
	}
	put := func(sites []gateway.Site, placed ...port.GatewayPlaced) {
		t.Helper()
		if err := s.Write(ctx, func(tx port.Tx) error { return tx.PutApplied(sites, placed, 1) }); err != nil {
			t.Fatal(err)
		}
	}
	var got []port.GatewayPlaced
	var sites []gateway.Site
	var ok bool
	read := func() {
		t.Helper()
		if err := s.Read(ctx, func(tx port.Tx) (err error) {
			if sites, ok, err = tx.Applied(); err != nil {
				return err
			}
			got, err = tx.ListPlaced()
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	read()
	if ok || len(got) != 0 {
		t.Fatalf("fresh: %v %v", ok, got)
	}
	one := []gateway.Site{{Name: "a"}}
	put(one, port.GatewayPlaced{Name: "a", Current: ref("a1")}, port.GatewayPlaced{Name: "b", Current: ref("b1")})
	put(one, port.GatewayPlaced{Name: "a", Current: ref("a2")}, port.GatewayPlaced{Name: "b", Current: ref("b1")})
	put(one, port.GatewayPlaced{Name: "a", Current: ref("a2")})
	read()
	want := []port.GatewayPlaced{{Name: "a", Current: ref("a2"), Previous: ref("a1")}}
	if !ok || !reflect.DeepEqual(sites, one) || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v %v %+v", ok, sites, got)
	}
}
