// Package i18n is the backend message catalog: one directory per locale
// (catalog/<locale>/*.json), each file a flat key → text map of one key
// space or product module. The loader merges a locale's files into one
// catalog; a duplicate key panics. Key spaces: err.* (one title per API
// error code), err.detail.* (the detail of an API error), result.* (a
// success receipt, an adoption note, a candidate reason), cli.*,
// notify.* (by notification topic), reason.*, trace.*, setting.*.
// Readers render a key in their own language. Texts use named
// placeholders, {name} or {name:kind}, filled from a map, so each
// language may order them freely; the kind says what the value is
// (see the Kind constants) so a reader can localize it. Standard library only.
package i18n

import (
	"embed"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

//go:embed catalog/*/*.json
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
		if !e.IsDir() {
			panic("i18n: catalog/" + e.Name() + " is not a locale directory")
		}
		loc := e.Name()
		parts, err := files.ReadDir("catalog/" + loc)
		if err != nil {
			panic(err)
		}
		c := &Catalog{Locale: loc, messages: map[string]string{}}
		for _, p := range parts {
			if p.IsDir() || !strings.HasSuffix(p.Name(), ".json") {
				panic("i18n: catalog/" + loc + "/" + p.Name() + " is not a catalog file")
			}
			b, err := files.ReadFile("catalog/" + loc + "/" + p.Name())
			if err != nil {
				panic(err)
			}
			var chunk map[string]string
			if err := json.Unmarshal(b, &chunk); err != nil {
				panic(fmt.Sprintf("i18n: catalog %s/%s: %v", loc, p.Name(), err))
			}
			for k, v := range chunk {
				if _, dup := c.messages[k]; dup {
					panic(fmt.Sprintf("i18n: catalog %s: duplicate key %s", loc, k))
				}
				c.messages[k] = v
			}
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

// Kinds of a placeholder's value. {name} is text; {name:time} is a point in
// time, an RFC3339 string in UTC (api.TimeArg); {name:duration} is a span, a
// whole number of seconds (api.DurationArg). A reader that can localize
// formats time values in its user's time zone and durations in its language;
// the catalog's own renderer (T) shows the time as given and the duration
// the way Go prints it.
const (
	KindText     = "text"
	KindTime     = "time"
	KindDuration = "duration"
)

// Kinds lists every placeholder kind.
var Kinds = []string{KindText, KindTime, KindDuration}

// Param is one placeholder of a text: its name and kind.
type Param struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}

var placeholder = regexp.MustCompile(`\{([a-z_]+)(?::([a-z]+))?\}`)

// Params lists the placeholders of a text, sorted by name, once each. A
// placeholder written with two kinds yields both.
func Params(text string) []Param {
	var out []Param
	for _, m := range placeholder.FindAllStringSubmatch(text, -1) {
		p := Param{Name: m[1], Kind: m[2]}
		if p.Kind == "" {
			p.Kind = KindText
		}
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b Param) int { return strings.Compare(a.Name+":"+a.Kind, b.Name+":"+b.Kind) })
	return out
}

// T renders key with its placeholders filled from params. A key missing
// everywhere renders as the key itself, so it is visible; a placeholder
// without a value stays as written.
func (c *Catalog) T(key string, params map[string]string) string {
	s, ok := c.Lookup(key)
	if !ok {
		return key
	}
	return placeholder.ReplaceAllStringFunc(s, func(m string) string {
		g := placeholder.FindStringSubmatch(m)
		v, ok := params[g[1]]
		if !ok {
			return m
		}
		if g[2] == KindDuration {
			if n, err := strconv.ParseInt(v, 10, 64); err == nil {
				return (time.Duration(n) * time.Second).String()
			}
		}
		return v
	})
}
