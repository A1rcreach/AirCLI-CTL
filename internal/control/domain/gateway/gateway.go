// Package gateway is the pure gateway model: sites (host names served by
// the gateway module), their routes and upstreams, and the console route
// to the control service. An adapter (adapter/caddy) translates it into the
// gateway program's configuration. The model holds no credential of any
// kind: authentication is the control service's and the host agent's business,
// and a site only names its certificate (the certificate module provides
// it).
package gateway

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
)

// Site is one set of host names with its routes.
type Site struct {
	Name  string   `json:"name"`
	Hosts []string `json:"hosts"`
	// Cert names the site's certificate ("" = none issued yet: the site is not served over https, only the ACME challenge on port 80).
	Cert   string  `json:"cert"`
	Routes []Route `json:"routes"`
}

// RouteAuth configures business-plane SSO forward_auth for a gateway route.
type RouteAuth struct {
	Required bool     `json:"required"`
	Groups   []string `json:"groups,omitempty"`
}

// Route sends a path prefix of a site to an upstream.
type Route struct {
	// Path is a prefix ("/" or "/grafana").
	Path string `json:"path"`
	// Upstream is "console" (the control service, which does its own sign-in)
	// or a loopback "host:port" / "unix:/path".
	Upstream string `json:"upstream"`
	// Auth optionally protects this route with business SSO forward_auth.
	Auth *RouteAuth `json:"auth,omitempty"`
}

// ConsoleUpstream is the upstream name of the control service.
const ConsoleUpstream = "console"

// Console is where the gateway reaches the control service's HTTP listener:
// exactly one of a unix socket (default) or a loopback address.
type Console struct {
	Socket string
	Addr   string
}

// Config is everything the gateway configuration is rendered from.
type Config struct {
	Sites   []Site
	Console Console
}

var siteRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
var hostRe = regexp.MustCompile(`^(\*\.)?[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
var pathRe = regexp.MustCompile(`^/([a-z0-9._-]+(/[a-z0-9._-]+)*)?$`)

// Validate checks a site and normalizes it (sorted hosts and routes).
func (s *Site) Validate() error {
	if !siteRe.MatchString(s.Name) {
		return fault.User(fault.Invalid, "err.detail.gateway.site_name_lowercase_letters_digits_most", nil, "site name: lowercase letters, digits and -, at most 63")
	}
	if len(s.Hosts) == 0 || len(s.Hosts) > 16 {
		return fault.User(fault.Invalid, "err.detail.gateway.site_s_1_16_hosts", map[string]string{"site": fmt.Sprint(s.Name)}, "site %s: 1..16 hosts", s.Name)
	}
	for _, h := range s.Hosts {
		if len(h) > 253 || !hostRe.MatchString(h) {
			return fault.User(fault.Invalid, "err.detail.gateway.site_host_name", map[string]string{"site": fmt.Sprint(s.Name), "value": fmt.Sprint(h)}, "site %s: %q is not a host name", s.Name, h)
		}
	}
	if s.Cert != "" && !siteRe.MatchString(s.Cert) {
		return fault.User(fault.Invalid, "err.detail.gateway.site_certificate_name_lowercase_letters_digits", map[string]string{"site": fmt.Sprint(s.Name)}, "site %s: certificate name: lowercase letters, digits and -", s.Name)
	}
	if len(s.Routes) == 0 || len(s.Routes) > 32 {
		return fault.User(fault.Invalid, "err.detail.gateway.site_s_1_32_routes", map[string]string{"site": fmt.Sprint(s.Name)}, "site %s: 1..32 routes", s.Name)
	}
	seen := map[string]bool{}
	for i := range s.Routes {
		r := &s.Routes[i]
		if !pathRe.MatchString(r.Path) || path.Clean(r.Path) != r.Path {
			return fault.User(fault.Invalid, "err.detail.gateway.site_route_path_want_prefix", map[string]string{"site": fmt.Sprint(s.Name), "path": fmt.Sprint(r.Path)}, "site %s: route path %q: want /prefix", s.Name, r.Path)
		}
		if seen[r.Path] {
			return fault.User(fault.Invalid, "err.detail.gateway.site_s_route_s_appears_twice", map[string]string{"site": fmt.Sprint(s.Name), "route": fmt.Sprint(r.Path)}, "site %s: route %s appears twice", s.Name, r.Path)
		}
		seen[r.Path] = true
		if err := checkUpstream(r.Upstream); err != nil {
			return err
		}
	}
	slices.Sort(s.Hosts)
	s.Hosts = slices.Compact(s.Hosts)
	// longest prefix first: the gateway tries routes in order
	slices.SortFunc(s.Routes, func(a, b Route) int {
		if len(a.Path) != len(b.Path) {
			return len(b.Path) - len(a.Path)
		}
		return strings.Compare(a.Path, b.Path)
	})
	return nil
}

func checkUpstream(u string) error {
	switch {
	case u == ConsoleUpstream:
		return nil
	case strings.HasPrefix(u, "unix:"):
		p := strings.TrimPrefix(u, "unix:")
		if !path.IsAbs(p) || path.Clean(p) != p || hasUnsafeCaddyChars(p) {
			return fault.User(fault.Invalid, "err.detail.gateway.unix_upstream", nil, "unix upstream needs an absolute clean path without spaces or directives")
		}
		return nil
	}
	ap, err := netip.ParseAddrPort(u)
	if err != nil || !ap.Addr().IsLoopback() || ap.Port() == 0 {
		return fault.User(fault.Invalid, "err.detail.gateway.upstream_loopback", map[string]string{"upstream": u}, "upstream %q: want console, unix:/path or a loopback host:port", u)
	}
	return nil
}

func hasUnsafeCaddyChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= ' ' || c == 0x7f || c == '{' || c == '}' || c == '"' || c == '\'' || c == '\\' || c == ';' || c == '#' {
			return true
		}
	}
	return false
}

// ValidateSites checks and normalizes every site; a host is served by
// one site only.
func ValidateSites(sites []Site) error {
	owner := map[string]string{}
	for i := range sites {
		if err := sites[i].Validate(); err != nil {
			return err
		}
		for _, h := range sites[i].Hosts {
			if o, dup := owner[h]; dup {
				return fault.User(fault.Invalid, "err.detail.gateway.host_served_both", map[string]string{"host": fmt.Sprint(h), "both": fmt.Sprint(o), "value": fmt.Sprint(sites[i].Name)}, "host %s is served by both %s and %s", h, o, sites[i].Name)
			}
			owner[h] = sites[i].Name
		}
	}
	return nil
}

// Validate checks the whole configuration: the sites (ValidateSites) and
// that a console route has the control service to go to.
func (c Config) Validate() error {
	if err := ValidateSites(c.Sites); err != nil {
		return err
	}
	if (c.Console.Socket == "") == (c.Console.Addr == "") && c.usesConsole() {
		return fault.User(fault.Invalid, "err.detail.gateway.console_route_set_exactly_one_control", nil, "console route: set exactly one of the control service socket or address")
	}
	if c.Console.Socket != "" {
		if err := checkUpstream("unix:" + c.Console.Socket); err != nil {
			return err
		}
	}
	if c.Console.Addr != "" {
		if err := checkUpstream(c.Console.Addr); err != nil {
			return err
		}
	}
	return nil
}

func (c Config) usesConsole() bool {
	for _, s := range c.Sites {
		for _, r := range s.Routes {
			if r.Upstream == ConsoleUpstream {
				return true
			}
		}
	}
	return false
}

// CanonicalText renders sites as deterministic, normalized, pretty-printed
// JSON for immutable config versioning and diffing. Sites are sorted by Name;
// each site's Hosts and Routes are copied and sorted so equivalent site sets
// produce identical text and SHA-256 digests.
func CanonicalText(sites []Site) string {
	norm := make([]Site, len(sites))
	for i, s := range sites {
		cp := Site{
			Name:   s.Name,
			Hosts:  append([]string(nil), s.Hosts...),
			Cert:   s.Cert,
			Routes: make([]Route, len(s.Routes)),
		}
		if cp.Hosts == nil {
			cp.Hosts = []string{}
		}
		slices.Sort(cp.Hosts)
		for j, r := range s.Routes {
			rc := Route{Path: r.Path, Upstream: r.Upstream}
			if r.Auth != nil {
				groups := append([]string(nil), r.Auth.Groups...)
				slices.Sort(groups)
				rc.Auth = &RouteAuth{Required: r.Auth.Required, Groups: groups}
			}
			cp.Routes[j] = rc
		}
		slices.SortFunc(cp.Routes, func(a, b Route) int { return cmp.Compare(a.Path, b.Path) })
		norm[i] = cp
	}
	slices.SortFunc(norm, func(a, b Site) int { return cmp.Compare(a.Name, b.Name) })
	b, _ := json.MarshalIndent(norm, "", "  ")
	return string(b) + "\n"
}

// ParseCanonical decodes a CanonicalText snapshot back into validated sites.
func ParseCanonical(text string) ([]Site, error) {
	var sites []Site
	if err := jsonstrict.Decode([]byte(text), &sites); err != nil {
		return nil, fault.User(fault.Invalid, "err.detail.gateway.invalid_snapshot", nil, "invalid gateway configuration snapshot: %v", err)
	}
	if sites == nil {
		sites = []Site{}
	}
	if err := ValidateSites(sites); err != nil {
		return nil, err
	}
	return sites, nil
}
