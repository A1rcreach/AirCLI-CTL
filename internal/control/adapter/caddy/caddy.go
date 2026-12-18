// Package caddy is the control service's gateway adapter for Caddy
// (port.Gateway): it renders the gateway model into a Caddyfile, checks
// and loads it through Caddy's admin API on its unix socket and checks
// that Caddy serves the placed certificates. The rendered configuration
// holds no credential — the console route is a plain reverse proxy to the
// control service, which signs users in itself, and certificates are named
// by the paths of the files the host agent placed.
package caddy

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/gateway"
)

// ACMEChallengePath is the one prefix port 80 forwards to the control service
// (control/server.ACMEChallengePrefix).
const ACMEChallengePath = "/.well-known/acme-challenge/"

// renderSites translates the model into site blocks. The output is
// deterministic (sites in the given order, routes longest prefix first).
// Caddy never obtains a certificate itself (the global block turns
// automatic HTTPS off): a site with a certificate gets an https block
// whose tls line is the certificate marker ("tls airctl-cert <name>",
// which Runtime turns into the files placed for it), and its port 80
// block forwards the ACME challenge prefix to the control service and
// redirects everything else to https; a site without one (not issued
// yet) gets no https block at all, and its port 80 block forwards the
// challenge prefix and answers everything else 503, so a first ACME order
// can be validated and nothing is served in clear. Every https block
// binds the inherited public listener and the generation's own loopback
// one ("bind fd/4 fd/5"), every port 80 block the inherited port 80
// listener ("bind fd/3"): Caddy opens no socket of its own. httpsPort is
// the port of the public https listener (web.gateway_listen.https): the
// redirect names it unless it is 443 (0: unknown, the redirect names
// none).
func renderSites(c gateway.Config, httpsPort int) ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	var b strings.Builder
	for _, s := range c.Sites {
		hosts := func(scheme string) string {
			h := make([]string, len(s.Hosts))
			for i, x := range s.Hosts {
				h[i] = scheme + x
			}
			return strings.Join(h, ", ")
		}
		rest := "\t\trespond \"no certificate for this site yet\" 503\n"
		if s.Cert != "" {
			fmt.Fprintf(&b, "\n%s {\n\tbind fd/%d fd/%d\n", hosts("https://"), FDHTTPS, FDVerify)
			fmt.Fprintf(&b, "\ttls %s %s\n", certMarker, s.Cert)
			for i, rt := range s.Routes {
				if rt.Path == "/" {
					b.WriteString("\thandle {\n")
				} else {
					fmt.Fprintf(&b, "\t@r%d path %s %s/*\n\thandle @r%d {\n", i, rt.Path, rt.Path, i)
				}
				if rt.Auth != nil && rt.Auth.Required {
					consoleTarget := target(gateway.ConsoleUpstream, c.Console)
					fmt.Fprintf(&b, "\t\tforward_auth %s {\n\t\t\turi /sso/forward-auth\n\t\t\tcopy_headers Remote-User Remote-Groups Remote-Email\n", consoleTarget)
					if len(rt.Auth.Groups) > 0 {
						fmt.Fprintf(&b, "\t\t\theader_up X-AirCreach-SSO-Groups %q\n", strings.Join(rt.Auth.Groups, ","))
					}
					b.WriteString("\t\t}\n")
				} else if rt.Upstream != gateway.ConsoleUpstream {
					// Strip any client-supplied identity headers so unauthenticated routes cannot spoof SSO headers.
					b.WriteString("\t\trequest_header -Remote-User\n\t\trequest_header -Remote-Groups\n\t\trequest_header -Remote-Email\n")
				}
				fmt.Fprintf(&b, "\t\treverse_proxy %s\n\t}\n", target(rt.Upstream, c.Console))
			}
			b.WriteString("}\n")
			rest = "\t\tredir https://{host}" + portSuffix(httpsPort) + "{uri} permanent\n"
		}
		fmt.Fprintf(&b, "\n%s {\n\tbind fd/%d\n\thandle %s* {\n\t\treverse_proxy %s\n\t}\n\thandle {\n%s\t}\n}\n",
			hosts("http://"), FDHTTP, ACMEChallengePath, target(gateway.ConsoleUpstream, c.Console), rest)
	}
	return []byte(b.String()), nil
}

// portSuffix is ":<port>" for an https port other than 443 (and 0).
func portSuffix(port int) string {
	if port == 0 || port == 443 {
		return ""
	}
	return ":" + strconv.Itoa(port)
}

func target(u string, con gateway.Console) string {
	if u == gateway.ConsoleUpstream {
		if con.Socket != "" {
			return "unix/" + con.Socket
		}
		return con.Addr
	}
	if p, ok := strings.CutPrefix(u, "unix:"); ok {
		return "unix/" + p
	}
	return u
}

// certMarker is the tls line renderSites writes for a certificate,
// replaced by the placed files' paths before anything is loaded.
const certMarker = "airctl-cert"
