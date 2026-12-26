package api

import (
	"reflect"
	"strings"
	"testing"
)

func TestValidateOps(t *testing.T) {
	if err := ValidateOps(); err != nil {
		t.Fatalf("ValidateOps failed: %v", err)
	}
}

func TestValidateSpecRejectsInvalid(t *testing.T) {
	base := Spec{
		Plane:    PlaneControl,
		Locality: LocalityHubGlobal,
		Effect:   EffectRead,
		New:      p[Empty](),
		Result:   res[Empty](),
	}
	if err := ValidateSpec("test.ok", base); err != nil {
		t.Fatalf("valid spec rejected: %v", err)
	}

	cases := []struct {
		name string
		op   Op
		mod  func(*Spec)
		want string
	}{
		{"empty op", "", func(s *Spec) {}, "empty operation name"},
		{"missing new", "test.op", func(s *Spec) { s.New = nil }, "missing params"},
		{"missing result", "test.op", func(s *Spec) { s.Result = nil }, "missing result"},
		{"missing plane", "test.op", func(s *Spec) { s.Plane = PlaneUnknown }, "Plane"},
		{"missing locality", "test.op", func(s *Spec) { s.Locality = LocalityUnknown }, "Locality"},
		{"missing effect", "test.op", func(s *Spec) { s.Effect = "" }, "Effect"},
		{"host hub-global conflict", "test.op", func(s *Spec) { s.Plane = PlaneHost; s.Locality = LocalityHubGlobal }, "LocalityNodeLocal"},
		{"host self-service conflict", "test.op", func(s *Spec) { s.Plane = PlaneHost; s.Locality = LocalityNodeLocal; s.Effect = EffectSelfService }, "EffectSelfService"},
		{"session without stream", "test.op", func(s *Spec) { s.Session = true; s.Stream = false }, "Stream=true"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := base
			tc.mod(&s)
			err := ValidateSpec(tc.op, s)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ValidateSpec = %v, want error containing %q", err, tc.want)
			}
		})
	}
}

func TestUnknownOpPlaneAndLocality(t *testing.T) {
	unknown := Op("does.not.exist")
	if unknown.Control() {
		t.Fatal("unknown op must not report Control=true")
	}
	if unknown.NodeLocal() {
		t.Fatal("unknown op must not report NodeLocal=true")
	}
	// Verify representative explicit declarations.
	if !OpIdentityWhoami.Control() || OpIdentityWhoami.NodeLocal() {
		t.Fatalf("identity.whoami: Control=%v NodeLocal=%v", OpIdentityWhoami.Control(), OpIdentityWhoami.NodeLocal())
	}
	if !OpServiceList.Control() || !OpServiceList.NodeLocal() {
		t.Fatalf("service.list: Control=%v NodeLocal=%v", OpServiceList.Control(), OpServiceList.NodeLocal())
	}
	if OpServiceMonitorScan.Control() || !OpServiceMonitorScan.NodeLocal() {
		t.Fatalf("service.monitor.scan: Control=%v NodeLocal=%v", OpServiceMonitorScan.Control(), OpServiceMonitorScan.NodeLocal())
	}
	if Ops[OpPlanApply].Effect != EffectWrite || Ops[OpEventsAck].Effect != EffectWrite || Ops[OpStateRestoreStream].Effect != EffectWrite {
		t.Fatalf("internal daemon writes must declare EffectWrite")
	}
	if Ops[OpSessionExec].Result == reflect.Type(nil) || !Ops[OpSessionExec].Session || !Ops[OpSessionExec].Stream {
		t.Fatalf("session.exec must declare Session=true and Stream=true")
	}
}
