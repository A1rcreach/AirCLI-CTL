package machine

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// GatewayCertMarker is the one tls line a site block the CTL service
// renders may carry: "tls airctl-cert <name>". It names a site
// certificate of the daemon, never a file: the daemon places the
// certificate's files in the gateway's runtime directory and puts their
// paths in when it composes the configuration it loads.
const GatewayCertMarker = "airctl-cert"

var (
	// gatewayCertName is api.SiteCertName (the domain does not import the
	// API; a test holds the two equal).
	gatewayCertName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,26}$`)
	siteAddress     = regexp.MustCompile(`^(https?://)?[a-z0-9*][a-z0-9.*-]*(:[0-9]{1,5})?$`)
	handleLine      = regexp.MustCompile(`^handle( @r[0-9]+| /[^\s{}"]*)? \{$`)
	matcherLine     = regexp.MustCompile(`^@r[0-9]+ path( /[^\s{}"]*)+$`)
	proxyLine       = regexp.MustCompile(`^reverse_proxy [^\s{}"]+$`)
	respondLine     = regexp.MustCompile(`^respond "[^"{}\\]*" [0-9]{3}$`)
)

// redirLine is the one redirect the renderer writes (port 80 to https).
const redirLine = "redir https://{host}{uri} permanent"

// CheckGatewaySites is the daemon's floor of the site blocks the CTL
// service sends (proxy.apply): only the lines its renderer writes — site
// addresses, handle blocks, path matchers, reverse_proxy, the https
// redirect, respond and the certificate marker — so the configuration
// cannot have the gateway read a file or the environment: no global
// options, no admin endpoint, no other tls form (file paths, load,
// subdirectives), no import, root or file_server, no placeholder but the
// redirect's {host}{uri} ({env.*}, {file.*}, {$VAR} …). It returns the
// certificates the markers name, sorted and unique.
func CheckGatewaySites(content string) ([]string, error) {
	var certs []string
	for i, raw := range strings.Split(content, "\n") {
		l := strings.TrimSpace(raw)
		bad := func(why string) error { return fmt.Errorf("line %d: %s (%q)", i+1, why, l) }
		switch {
		case l == "" || l == "}" || l == redirLine:
			continue
		case strings.HasPrefix(l, "tls"):
			f := strings.Fields(l)
			if len(f) != 3 || f[0] != "tls" || f[1] != GatewayCertMarker || !gatewayCertName.MatchString(f[2]) {
				return nil, bad("the only tls line is \"tls " + GatewayCertMarker + " <certificate name>\"")
			}
			certs = append(certs, f[2])
			continue
		}
		if strings.ContainsAny(l, "{}") && !strings.HasSuffix(l, " {") || strings.Count(l, "{") > 1 || strings.Contains(l, "}") {
			return nil, bad("no placeholder or inline block is accepted")
		}
		switch {
		case handleLine.MatchString(l), matcherLine.MatchString(l), proxyLine.MatchString(l), respondLine.MatchString(l):
		case strings.HasSuffix(l, " {") && addresses(strings.TrimSuffix(l, " {")):
		default:
			return nil, bad("only the site blocks airctl renders are accepted")
		}
	}
	slices.Sort(certs)
	return slices.Compact(certs), nil
}

// addresses reports whether s is a comma-separated list of site addresses.
func addresses(s string) bool {
	for _, a := range strings.Split(s, ",") {
		if !siteAddress.MatchString(strings.TrimSpace(a)) {
			return false
		}
	}
	return true
}
