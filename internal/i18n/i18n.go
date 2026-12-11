// Package i18n is the message catalog shared by the CLI, the local web
// page and notification rendering: one embedded JSON file per locale
// (catalog/<locale>.json, a flat key → text map). Key spaces: err.* (one
// per API error code), cli.*, notify.* (by notification topic), web.*.
// Texts use named placeholders, {name}, filled from a map, so each
// language may order them freely. Standard library only.
package i18n

import (
	"embed"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

//go:embed catalog/*.json
var files embed.FS

// Fallback is the locale used for keys a catalog lacks and when nothing
// selects a supported locale.
const Fallback = "en"

// Catalog is one locale's messages.
type Catalog struct {
	Locale   string
	messages map[string]string
	fallback *Catalog
}

var catalogs = func() map[string]*Catalog {
	es, err := files.ReadDir("catalog")
	if err != nil {
		panic(err)
	}
	m := map[string]*Catalog{}
	for _, e := range es {
		loc := strings.TrimSuffix(e.Name(), ".json")
		b, err := files.ReadFile("catalog/" + e.Name())
		if err != nil {
			panic(err)
		}
		c := &Catalog{Locale: loc}
		if err := json.Unmarshal(b, &c.messages); err != nil {
			panic(fmt.Sprintf("i18n: catalog %s: %v", e.Name(), err))
		}
		m[loc] = c
	}
	for loc, c := range m {
		if loc != Fallback {
			c.fallback = m[Fallback]
		}
	}
	return m
}()

// Locales lists the supported locales, sorted.
func Locales() []string {
	out := make([]string, 0, len(catalogs))
	for l := range catalogs {
		out = append(out, l)
	}
	slices.Sort(out)
	return out
}

// For returns the catalog of a supported locale (the fallback otherwise).
func For(locale string) *Catalog {
	if c, ok := catalogs[locale]; ok {
		return c
	}
	return catalogs[Fallback]
}

// Resolve picks the first candidate naming a supported locale. A
// candidate may be a POSIX locale ("zh_CN.UTF-8", "en_US") or a tag
// ("zh-CN", "en"); empty, "C" and "POSIX" are skipped. Nothing matching
// selects Fallback.
func Resolve(candidates ...string) string {
	for _, c := range candidates {
		if l, ok := match(c); ok {
			return l
		}
	}
	return Fallback
}

func match(s string) (string, bool) {
	if i := strings.IndexAny(s, ".@"); i >= 0 {
		s = s[:i]
	}
	s = strings.ReplaceAll(s, "_", "-")
	if s == "" || s == "C" || s == "POSIX" {
		return "", false
	}
	for l := range catalogs {
		if strings.EqualFold(l, s) {
			return l, true
		}
	}
	lang, _, _ := strings.Cut(s, "-")
	for _, l := range Locales() { // "zh" → zh-CN, "en-US" → en
		if base, _, _ := strings.Cut(l, "-"); strings.EqualFold(base, lang) {
			return l, true
		}
	}
	return "", false
}

// Has reports whether the catalog itself (not its fallback) defines key.
func (c *Catalog) Has(key string) bool { _, ok := c.messages[key]; return ok }

// Keys lists the catalog's own keys, sorted.
func (c *Catalog) Keys() []string {
	out := make([]string, 0, len(c.messages))
	for k := range c.messages {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// Lookup returns the text of key, from the fallback catalog if this one
// lacks it.
func (c *Catalog) Lookup(key string) (string, bool) {
	if s, ok := c.messages[key]; ok {
		return s, true
	}
	if c.fallback != nil {
		return c.fallback.Lookup(key)
	}
	return "", false
}

// T renders key with its {name} placeholders filled from params. A key
// missing everywhere renders as the key itself, so it is visible.
func (c *Catalog) T(key string, params map[string]string) string {
	s, ok := c.Lookup(key)
	if !ok {
		return key
	}
	for k, v := range params {
		s = strings.ReplaceAll(s, "{"+k+"}", v)
	}
	return s
}

// JSON is the catalog as served to the web page (own keys only; the page
// falls back to the fallback locale itself).
func (c *Catalog) JSON() []byte {
	b, _ := json.Marshal(c.messages)
	return b
}
