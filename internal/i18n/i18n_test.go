package i18n

import (
	"regexp"
	"slices"
	"testing"
)

// Every key exists in every locale, with the same placeholders.
func TestCatalogsComplete(t *testing.T) {
	if !slices.Contains(Locales(), "zh-CN") || !slices.Contains(Locales(), "en") {
		t.Fatalf("locales %v", Locales())
	}
	ph := regexp.MustCompile(`\{[a-z_]+\}`)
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
			pa, pb := ph.FindAllString(a, -1), ph.FindAllString(b, -1)
			slices.Sort(pa)
			slices.Sort(pb)
			if !slices.Equal(pa, pb) {
				t.Errorf("%s %s: placeholders %v, en has %v", l, k, pb, pa)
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
