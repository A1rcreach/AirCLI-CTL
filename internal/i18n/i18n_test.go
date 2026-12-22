package i18n

import (
	"slices"
	"strings"
	"testing"
)

// CatalogPrefixes are the key spaces the backend catalog owns.
var CatalogPrefixes = []string{"cli.", "err.", "notify.", "reason.", "result.", "setting.", "trace."}

func TestCatalogPrefixes(t *testing.T) {
	for _, k := range For("en").Keys() {
		ok := false
		for _, p := range CatalogPrefixes {
			if strings.HasPrefix(k, p) {
				ok = true
				break
			}
		}
		if !ok {
			t.Errorf("%s is outside the catalog key spaces %v", k, CatalogPrefixes)
		}
		if k == "err.detail." || k == "result." {
			t.Errorf("%s is not a catalog key", k)
		}
		if strings.HasPrefix(k, "err.detail.") {
			rest := strings.TrimPrefix(k, "err.detail.")
			kind := rest == "invalid" || rest == "denied" || rest == "not_found" || rest == "conflict" || rest == "safety_check" || rest == "service_failed" || rest == "command_failed" || rest == "unsupported" || rest == "unavailable" || rest == "interrupted" || rest == "contract" || rest == "internal"
			if !kind && strings.Count(rest, ".") != 1 {
				t.Errorf("%s is not err.detail.<kind> or err.detail.<module>.<name>", k)
			}
			if i := strings.LastIndex(rest, "_"); i >= 0 && len(rest)-i-1 == 6 {
				hex := true
				for _, c := range rest[i+1:] {
					if c < '0' || c > '9' && (c < 'a' || c > 'f') {
						hex = false
					}
				}
				if hex {
					t.Errorf("%s still has a hash suffix", k)
				}
			}
		}
		if strings.HasPrefix(k, "result.") && strings.Count(k, ".") < 2 {
			t.Errorf("%s is not result.<module>.<name>", k)
		}
	}
}

// Every key exists in every locale, with the same placeholders.
func TestCatalogsComplete(t *testing.T) {
	if !slices.Contains(Locales(), "zh-CN") || !slices.Contains(Locales(), "en") {
		t.Fatalf("locales %v", Locales())
	}
	en := For("en")
	for _, l := range Locales() {
		c := For(l)
		for _, k := range en.Keys() {
			if !c.Has(k) {
				t.Errorf("%s lacks %s", l, k)
				continue
			}
			a, _ := en.Lookup(k)
			b, _ := c.Lookup(k)
			pa, pb := Params(a), Params(b)
			if !slices.Equal(pa, pb) {
				t.Errorf("%s %s: placeholders %v, en has %v", l, k, pb, pa)
			}
			for _, p := range pa {
				if !slices.Contains(Kinds, p.Kind) {
					t.Errorf("%s: placeholder %s has the unknown kind %q", k, p.Name, p.Kind)
				}
			}
			if strings.Count(a, "{") != len(placeholder.FindAllString(a, -1)) {
				t.Errorf("%s: a brace that is no {name} or {name:kind} placeholder", k)
			}
			for _, p := range pa {
				if len(p.Name) == 1 && p.Name[0] >= 'a' && p.Name[0] <= 'j' {
					t.Errorf("%s: mechanical placeholder {%s}", k, p.Name)
				}
			}
		}
		for _, k := range c.Keys() {
			if !en.Has(k) {
				t.Errorf("%s has %s, en does not", l, k)
			}
		}
	}
}

func TestResolveAndRender(t *testing.T) {
	for in, want := range map[string]string{"zh_CN.UTF-8": "zh-CN", "zh": "zh-CN", "en_US.UTF-8": "en", "C": "en", "": "en", "fr_FR": "en"} {
		if got := Resolve(in); got != want {
			t.Errorf("Resolve(%q) = %q, want %q", in, got, want)
		}
	}
	if got := Resolve("", "C.UTF-8", "zh_CN.UTF-8"); got != "zh-CN" {
		t.Errorf("first supported candidate: %q", got)
	}
	if got := For("zh-CN").T("cli.notify.count", map[string]string{"unread": "1", "total": "3"}); got != "未读 1 条，共 3 条" {
		t.Errorf("render %q", got)
	}
	if got := For("zh-CN").T("no.such.key", nil); got != "no.such.key" {
		t.Errorf("missing key %q", got)
	}
}

// Kinds of placeholders render for the CLI: a time as given, a duration of
// seconds the way Go prints it.
func TestPlaceholderKinds(t *testing.T) {
	c := For("en")
	if got := c.T("notify.gateway.process_failed.body", map[string]string{"error": "boom", "retry": "90"}); got != "boom. The next attempt is in 1m30s." {
		t.Errorf("duration %q", got)
	}
	if got := Params("a {x:time} {y} {x:time} {z:duration}"); !slices.Equal(got, []Param{{"x", KindTime}, {"y", KindText}, {"z", KindDuration}}) {
		t.Errorf("params %v", got)
	}
}
