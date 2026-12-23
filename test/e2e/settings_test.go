package e2e_test

import (
	"context"
	"encoding/json"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	ctlaudit "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"
	ctlport "github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// The System section's configured part is admin only; a world without
// TCP links lists none.
func TestSystemConfig(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	var s api.SystemConfigResult
	if err := w.As("bob", api.OpSystemConfigShow, api.Empty{}, &s); err == nil {
		t.Fatal("an account of the user role read the System section")
	}
	w.Must("alice", api.OpSystemConfigShow, api.Empty{}, &s)
	if len(s.Channels) != 0 {
		t.Fatalf("links of a world without TCP links: %+v", s.Channels)
	}
}

func systemValue(t *testing.T, w *world.World, key string) api.SystemSettingValue {
	t.Helper()
	var s api.SettingSystemShowResult
	w.Must("alice", api.OpSettingSystemShow, api.Empty{}, &s)
	for _, e := range s.Items {
		if e.Key == key {
			return e
		}
	}
	t.Fatalf("system item %s not listed: %+v", key, s.Items)
	return api.SystemSettingValue{}
}

// The catalog: every item with texts in both locales; the digest the
// caller holds gets unchanged and no items; any account may read it.
func TestSettingCatalog(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	var c api.SettingCatalogResult
	w.Must("bob", api.OpSettingCatalog, api.SettingCatalogParams{}, &c)
	if c.Unchanged || c.Digest == "" || len(c.Items) < 20 {
		t.Fatalf("catalog: %d items, digest %q, unchanged %v", len(c.Items), c.Digest, c.Unchanged)
	}
	keys := map[string]api.SettingItem{}
	for _, it := range c.Items {
		keys[it.Key] = it
		for _, l := range []string{"en", "zh-CN"} {
			tx := it.Text[l]
			if tx.Title == "" || tx.Help == "" || len(tx.Values) != len(it.Values) {
				t.Errorf("%s: texts in %s: %+v", it.Key, l, tx)
			}
		}
		if _, ok := c.Categories[it.Category]; !ok {
			t.Errorf("%s: category %s has no names", it.Key, it.Category)
		}
	}
	hold := keys["ui.confirm_hold_ms"]
	if hold.Scope != "account" || hold.Kind != "int" || string(hold.Default) != "1200" || *hold.Min != 800 || *hold.Max != 3000 || *hold.Step != 100 ||
		!hold.Security || !hold.Lockable || !hold.Floor {
		t.Errorf("ui.confirm_hold_ms: %+v", hold)
	}
	if g := keys["identity.login.max_failures"]; g.Scope != "system" || g.Category != "security" || g.Public {
		t.Errorf("identity.login.max_failures: %+v", g)
	}
	var again api.SettingCatalogResult
	w.Must("bob", api.OpSettingCatalog, api.SettingCatalogParams{Digest: c.Digest}, &again)
	if !again.Unchanged || again.Digest != c.Digest || again.Items != nil {
		t.Fatalf("catalog with the current digest: %+v", again)
	}
}

// User values: each account its own, validated, counted by the revision,
// bound by the administrators' policies (a lock, a floor), reset to the
// defaults; the effective values follow.
func TestUserSettings(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	show := func(user string) api.SettingShowResult {
		var s api.SettingShowResult
		w.Must(user, api.OpSettingShow, api.Empty{}, &s)
		return s
	}
	set := func(user, key, value string) (api.SettingWriteResult, error) {
		var r api.SettingWriteResult
		err := w.As(user, api.OpSettingSet, api.SettingSetParams{Key: key, Value: json.RawMessage(value)}, &r)
		return r, err
	}
	s := show("bob")
	if s.Account != "bob" || s.Revision != 0 || len(s.Values) != 0 || string(s.Effective["ui.theme"]) != `"dark"` || s.CatalogDigest == "" {
		t.Fatalf("fresh show: %+v", s)
	}
	r, err := set("bob", "ui.theme", `"light"`)
	if err != nil || r.Revision != 1 || string(r.Effective["ui.theme"]) != `"light"` {
		t.Fatalf("set theme: %+v %v", r, err)
	}
	if string(show("alice").Effective["ui.theme"]) != `"dark"` {
		t.Fatal("bob's value reached alice")
	}
	for _, bad := range [][2]string{{"ui.theme", `"pink"`}, {"ui.confirm_hold_ms", "850"}, {"ui.confirm_hold_ms", "5000"}, {"no.such", "1"},
		{"identity.login.max_failures", "5"}, {"service.columns", `["name","name"]`}} {
		if _, err := set("bob", bad[0], bad[1]); world.Code(err) != api.CodeInvalid {
			t.Errorf("set %s %s: %v", bad[0], bad[1], err)
		}
	}
	if _, err := set("bob", "ui.confirm_hold_ms", "900"); err != nil {
		t.Fatal(err)
	}
	// a floor raises what is in force and refuses values below it; only
	// an administrator sets one, only on an item that allows it
	floor := int64(1500)
	if err := w.As("bob", api.OpSettingLockSet, api.SettingLockSetParams{Key: "ui.confirm_hold_ms", Floor: &floor}, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("bob set a policy: %v", err)
	}
	if err := w.As("alice", api.OpSettingLockSet, api.SettingLockSetParams{Key: "ui.theme", Floor: &floor}, nil); world.Code(err) != api.CodeInvalid {
		t.Fatalf("floor on an enum: %v", err)
	}
	if err := w.As("alice", api.OpSettingLockSet, api.SettingLockSetParams{Key: "ui.theme", Lock: json.RawMessage(`"light"`)}, nil); world.Code(err) != api.CodeInvalid {
		t.Fatalf("lock on an item that is not lockable: %v", err)
	}
	w.Must("alice", api.OpSettingLockSet, api.SettingLockSetParams{Key: "ui.confirm_hold_ms", Floor: &floor}, nil)
	s = show("bob")
	if string(s.Effective["ui.confirm_hold_ms"]) != "1500" || string(s.Values["ui.confirm_hold_ms"]) != "900" || *s.Locks["ui.confirm_hold_ms"].Floor != 1500 || s.Locks["ui.confirm_hold_ms"].UpdatedBy != "alice" {
		t.Fatalf("under a floor: %+v", s)
	}
	if _, err := set("bob", "ui.confirm_hold_ms", "1000"); world.Code(err) != api.CodeDenied {
		t.Fatalf("a value below the floor: %v", err)
	}
	if _, err := set("bob", "ui.confirm_hold_ms", "2000"); err != nil {
		t.Fatal(err)
	}
	// a lock wins over every value
	w.Must("alice", api.OpSettingLockSet, api.SettingLockSetParams{Key: "ui.time_zone", Lock: json.RawMessage(`"UTC"`)}, nil)
	if _, err := set("bob", "ui.time_zone", `"local"`); world.Code(err) != api.CodeDenied {
		t.Fatalf("a locked item: %v", err)
	}
	if string(show("bob").Effective["ui.time_zone"]) != `"UTC"` {
		t.Fatal("lock not in force")
	}
	w.Must("alice", api.OpSettingLockClear, api.SettingKeyParams{Key: "ui.time_zone"}, nil)
	if err := w.As("alice", api.OpSettingLockClear, api.SettingKeyParams{Key: "ui.time_zone"}, nil); world.Code(err) != api.CodeNotFound {
		t.Fatalf("clearing no policy: %v", err)
	}
	// reset: one key, then all
	var rr api.SettingWriteResult
	w.Must("bob", api.OpSettingReset, api.SettingResetParams{Keys: []string{"ui.theme"}}, &rr)
	if string(rr.Effective["ui.theme"]) != `"dark"` || string(rr.Effective["ui.confirm_hold_ms"]) != "2000" {
		t.Fatalf("reset one: %+v", rr)
	}
	w.Must("bob", api.OpSettingReset, api.SettingResetParams{}, &rr)
	s = show("bob")
	if len(s.Values) != 0 || string(s.Effective["ui.confirm_hold_ms"]) != "1500" || s.Revision != rr.Revision || s.Revision != 5 {
		t.Fatalf("after reset all: %+v", s)
	}
	// root on this host has no account, so no personal values
	if _, err := set("root", "ui.theme", `"light"`); world.Code(err) != api.CodeInvalid {
		t.Errorf("root's own value: %v", err)
	}
	// an account's values go with it
	if _, err := set("bob", "ui.theme", `"light"`); err != nil {
		t.Fatal(err)
	}
	w.Must("alice", api.OpIdentityAccountDelete, api.NameParams{Name: "bob"}, nil)
	if err := w.CTLDB.Read(context.Background(), func(tx ctlport.Tx) error {
		vs, _, err := tx.UserSettings("bob")
		if len(vs) != 0 {
			t.Errorf("bob's values outlived him: %+v", vs)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// System values: changed by an admin only, validated, audited, in force
// at once.
func TestSystemSettings(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	const key = "sso.oidc.rotation_grace_seconds"
	e := systemValue(t, w, key)
	if string(e.Current) != "3600" || string(e.Default) != "3600" || e.UpdatedBy != "" {
		t.Fatalf("initial value %+v", e)
	}
	set := func(user string, v string) error {
		return w.As(user, api.OpSettingSystemSet, api.SettingSetParams{Key: key, Value: json.RawMessage(v)}, nil)
	}
	if err := set("bob", "120"); err == nil || world.Code(err) != api.CodeDenied {
		t.Fatalf("an account of the user role changed a system value: %v", err)
	}
	for _, bad := range []string{"59", "0", "-1", "86401", `"600"`, "true"} {
		if err := set("alice", bad); world.Code(err) != api.CodeInvalid {
			t.Errorf("value %s: %v", bad, err)
		}
	}
	if err := w.As("alice", api.OpSettingSystemSet, api.SettingSetParams{Key: "ui.theme", Value: json.RawMessage(`"light"`)}, nil); world.Code(err) != api.CodeInvalid {
		t.Errorf("a user item as a system one: %v", err)
	}
	if e := systemValue(t, w, key); string(e.Current) != "3600" {
		t.Fatalf("a refused change was stored: %+v", e)
	}
	for _, ok := range []string{"60", "86400"} {
		if err := set("alice", ok); err != nil {
			t.Errorf("value %s: %v", ok, err)
		}
	}
	// in force at once: the retire time a rotation lists follows the
	// value, with no restart (the world runs on the system clock, so a
	// second or two of drift is allowed)
	var rotated api.OIDCKeyInfo
	for range 2 { // the first makes the key, the second rotates it out
		w.Must("alice", api.OpSSOOIDCKeyRotate, api.OIDCKeyRotateParams{Alg: "EdDSA"}, &rotated)
	}
	retireAt := func() int64 {
		var ks []api.OIDCKeyInfo
		w.Must("alice", api.OpSSOOIDCKeyList, api.OIDCKeyListParams{Alg: "EdDSA"}, &ks)
		for _, k := range ks {
			if !k.Current {
				return k.RetireAt - time.Now().Unix()
			}
		}
		t.Fatalf("no rotated-out key: %+v", ks)
		return 0
	}
	if err := set("alice", "300"); err != nil {
		t.Fatal(err)
	}
	if got := retireAt(); got < 297 || got > 300 {
		t.Errorf("rotated-out key retires in %ds, want 300", got)
	}
	if err := set("alice", "1200"); err != nil {
		t.Fatal(err)
	}
	if got := retireAt(); got < 1197 || got > 1200 {
		t.Errorf("rotated-out key retires in %ds after lengthening, want 1200", got)
	}
	if e := systemValue(t, w, key); string(e.Current) != "1200" || e.UpdatedBy != "alice" || e.UpdatedAt == 0 {
		t.Fatalf("value after change %+v", e)
	}
	// every change is in the audit, the refused ones as refusals
	var okCount, denied int
	for _, r := range w.CTLAudit() {
		if r.Op == string(api.OpSettingSystemSet) {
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

// The confirmation method (hold or type, lockable) and the go-to
// shortcuts (a list of "keys=target", keys one to three space-separated
// letters or digits, no element twice; what keys mean is the web's).
func TestInteractionSettings(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	var c api.SettingCatalogResult
	w.Must("bob", api.OpSettingCatalog, api.SettingCatalogParams{}, &c)
	items := map[string]api.SettingItem{}
	for _, it := range c.Items {
		items[it.Key] = it
	}
	cm := items["ui.confirm_method"]
	if cm.Kind != "enum" || string(cm.Default) != `"hold"` || !slices.Equal(cm.Values, []string{"hold", "type"}) || !cm.Security || !cm.Lockable {
		t.Errorf("ui.confirm_method: %+v", cm)
	}
	sc := items["ui.shortcuts_go_to"]
	if sc.Kind != "list" || string(sc.Default) != "[]" || sc.Pattern == "" || sc.MaxItems != 50 || len(sc.Values) != 0 {
		t.Errorf("ui.shortcuts_go_to: %+v", sc)
	}
	set := func(user, key, value string) error {
		return w.As(user, api.OpSettingSet, api.SettingSetParams{Key: key, Value: json.RawMessage(value)}, nil)
	}
	for _, bad := range [][2]string{{"ui.confirm_method", `"click"`}, {"ui.shortcuts_go_to", `["g s=services","g s=services"]`},
		{"ui.shortcuts_go_to", `["G S=services"]`}, {"ui.shortcuts_go_to", `["g s x y=services"]`}, {"ui.shortcuts_go_to", `["g s="]`},
		{"ui.shortcuts_go_to", `"g s=services"`}} {
		if err := set("bob", bad[0], bad[1]); world.Code(err) != api.CodeInvalid {
			t.Errorf("set %s %s: %v", bad[0], bad[1], err)
		}
	}
	if err := set("bob", "ui.shortcuts_go_to", `["g s=services","g a=audit","1=settings"]`); err != nil {
		t.Fatal(err)
	}
	if err := set("bob", "ui.confirm_method", `"type"`); err != nil {
		t.Fatal(err)
	}
	w.Must("alice", api.OpSettingLockSet, api.SettingLockSetParams{Key: "ui.confirm_method", Lock: json.RawMessage(`"hold"`)}, nil)
	var s api.SettingShowResult
	w.Must("bob", api.OpSettingShow, api.Empty{}, &s)
	if string(s.Effective["ui.confirm_method"]) != `"hold"` || string(s.Values["ui.confirm_method"]) != `"type"` {
		t.Errorf("a locked method: effective %s, value %s", s.Effective["ui.confirm_method"], s.Values["ui.confirm_method"])
	}
	if err := set("bob", "ui.confirm_method", `"type"`); err == nil {
		t.Error("set a locked item")
	}
}

// The plugin items: a user's two, the administrators' four Public
// allowances (every account reads them) and the allow/block rules.
func TestPluginSettings(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	var c api.SettingCatalogResult
	w.Must("bob", api.OpSettingCatalog, api.SettingCatalogParams{}, &c)
	items := map[string]api.SettingItem{}
	for _, it := range c.Items {
		if strings.HasPrefix(it.Key, "plugin.") {
			items[it.Key] = it
		}
	}
	if len(items) != 7 || c.Categories["plugins"]["zh-CN"] != "插件" {
		t.Fatalf("plugin items: %d, category %v", len(items), c.Categories["plugins"])
	}
	if it := items["plugin.risk_detail"]; it.Scope != "account" || string(it.Default) != `"full"` || !slices.Equal(it.Values, []string{"summary", "full"}) {
		t.Errorf("risk_detail: %+v", it)
	}
	if it := items["plugin.notify_events"]; it.Scope != "account" || it.Kind != "list" || len(it.Values) != 4 || string(it.Default) != `["installed","updated","permission_changed","globally_disabled"]` {
		t.Errorf("notify_events: %+v", it)
	}
	for _, k := range []string{"plugin.allow_forms", "plugin.allow_popups", "plugin.allow_external_origins", "plugin.allow_inspector"} {
		if it := items[k]; it.Scope != "system" || it.Kind != "bool" || string(it.Default) != "true" || !it.Public || !it.Security {
			t.Errorf("%s: %+v", k, it)
		}
	}
	if it := items["plugin.rules"]; it.Scope != "system" || it.Public || it.MaxItems != 200 || string(it.Default) != "[]" || it.Pattern == "" {
		t.Errorf("rules: %+v", it)
	}
	sys := func(key, v string) error {
		return w.As("alice", api.OpSettingSystemSet, api.SettingSetParams{Key: key, Value: json.RawMessage(v)}, nil)
	}
	if err := sys("plugin.rules", `["allow signer:ed25519:ab12","block status","block status@1.2.0"]`); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{`["deny status"]`, `["allow"]`, `["block Status"]`, `["allow a@"]`} {
		if err := sys("plugin.rules", bad); world.Code(err) != api.CodeInvalid {
			t.Errorf("rules %s: %v", bad, err)
		}
	}
	if err := sys("plugin.allow_popups", "false"); err != nil {
		t.Fatal(err)
	}
	var s api.SettingShowResult
	w.Must("bob", api.OpSettingShow, api.Empty{}, &s)
	if string(s.SystemEffective["plugin.allow_popups"]) != "false" || string(s.SystemEffective["plugin.allow_forms"]) != "true" {
		t.Errorf("Public allowances: %v", s.SystemEffective)
	}
	if _, seen := s.SystemEffective["plugin.rules"]; seen {
		t.Error("an account reads the rules")
	}
	if err := w.As("bob", api.OpSettingSet, api.SettingSetParams{Key: "plugin.notify_events", Value: json.RawMessage(`["updated","updated"]`)}, nil); world.Code(err) != api.CodeInvalid {
		t.Errorf("an element twice: %v", err)
	}
	w.Must("bob", api.OpSettingSet, api.SettingSetParams{Key: "plugin.notify_events", Value: json.RawMessage(`["updated"]`)}, nil)
}
