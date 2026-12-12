package world

import (
	"strings"
	"testing"
	"time"

	ctlaudit "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// The System section: settings are admin only; the link operations take
// a link name (ctl or remote) and refuse an unconfigured or unknown one.
func TestSystemSection(t *testing.T) {
	w := New(t)
	var s api.SystemSettingsResult
	if err := w.As("bob", api.OpSystemSettingsShow, api.Empty{}, &s); err == nil {
		t.Fatal("an account of the user role read the System section")
	}
	w.Must("alice", api.OpSystemSettingsShow, api.Empty{}, &s)
	if len(s.Links) != 0 {
		t.Fatalf("links of a world without TCP links: %+v", s.Links)
	}
	var st api.LinkStatusResult
	if err := w.As("alice", api.OpSystemLinkStatus, api.LinkParams{Link: api.LinkRemote}, &st); err == nil || !strings.Contains(err.Error(), "AIR-UNSUPPORTED") {
		t.Fatalf("unconfigured remote link: %v", err)
	}
	if err := w.As("alice", api.OpSystemLinkRotate, api.LinkParams{Link: "bogus"}, &st); err == nil || !strings.Contains(err.Error(), "unknown link") {
		t.Fatalf("unknown link: %v", err)
	}
}

func setting(t *testing.T, w *World, key string) api.SettingInfo {
	t.Helper()
	var s api.SystemSettingsResult
	w.Must("alice", api.OpSystemSettingsShow, api.Empty{}, &s)
	for _, e := range s.Editable {
		if e.Key == key {
			return e
		}
	}
	t.Fatalf("setting %s not listed: %+v", key, s.Editable)
	return api.SettingInfo{}
}

// The run-time settings: listed with default and bounds, changed by an
// admin only, validated, audited, in force at once.
func TestRuntimeSettings(t *testing.T) {
	w := New(t)
	const key = "identity.oidc.rotation_grace_seconds"
	e := setting(t, w, key)
	if e.Current != 600 || e.Default != 600 || e.Min != 60 || e.Max != 86400 || e.UpdatedBy != "" {
		t.Fatalf("initial setting %+v", e)
	}
	set := func(user string, v int64) error {
		return w.As(user, api.OpSystemSettingsSet, api.SettingSetParams{Key: key, Value: v}, nil)
	}
	if err := set("bob", 120); err == nil || Code(err) != api.CodeDenied {
		t.Fatalf("an account of the user role changed a setting: %v", err)
	}
	for _, bad := range []int64{59, 0, -1, 86401} {
		if err := set("alice", bad); Code(err) != api.CodeInvalid {
			t.Errorf("value %d: %v", bad, err)
		}
	}
	if err := w.As("alice", api.OpSystemSettingsSet, api.SettingSetParams{Key: "no.such", Value: 5}, nil); Code(err) != api.CodeInvalid {
		t.Errorf("unknown key: %v", err)
	}
	if e := setting(t, w, key); e.Current != 600 {
		t.Fatalf("a refused change was stored: %+v", e)
	}
	// the bounds themselves are allowed
	for _, ok := range []int64{60, 86400} {
		if err := set("alice", ok); err != nil {
			t.Errorf("value %d: %v", ok, err)
		}
	}
	// in force at once: the retire time a rotation lists follows the
	// setting, with no restart (the world runs on the system clock, so a
	// second or two of drift is allowed)
	var rotated api.OIDCKeyInfo
	for range 2 { // the first makes the key (the world's daemon makes keys on first use), the second rotates it out
		w.Must("alice", api.OpIdentityOIDCKeyRotate, api.OIDCKeyRotateParams{Alg: "ES256"}, &rotated)
	}
	retireAt := func() int64 {
		var ks []api.OIDCKeyInfo
		w.Must("alice", api.OpIdentityOIDCKeyList, api.OIDCKeyListParams{Alg: "ES256"}, &ks)
		for _, k := range ks {
			if !k.Current {
				return k.RetireAt - time.Now().Unix()
			}
		}
		t.Fatalf("no rotated-out key: %+v", ks)
		return 0
	}
	if err := set("alice", 300); err != nil {
		t.Fatal(err)
	}
	if got := retireAt(); got < 297 || got > 300 {
		t.Errorf("rotated-out key retires in %ds, want 300", got)
	}
	if err := set("alice", 1200); err != nil {
		t.Fatal(err)
	}
	if got := retireAt(); got < 1197 || got > 1200 {
		t.Errorf("rotated-out key retires in %ds after lengthening, want 1200", got)
	}
	if e := setting(t, w, key); e.Current != 1200 || e.UpdatedBy != "alice" || e.UpdatedAt == 0 {
		t.Fatalf("setting after change %+v", e)
	}
	// every change is in the audit, the refused ones as refusals
	// (the control plane's audit: settings are its own)
	var okCount, denied int
	for _, r := range w.CTLAudit() {
		if r.Op == string(api.OpSystemSettingsSet) {
			switch {
			case r.Phase == ctlaudit.Intent && r.Decision == "deny":
				denied++
			case r.Phase == ctlaudit.Result && r.Outcome == "ok":
				okCount++
			}
		}
	}
	if okCount != 4 || denied != 1 {
		t.Errorf("audit: %d changes, %d denials; want 4 and 1", okCount, denied)
	}
}
