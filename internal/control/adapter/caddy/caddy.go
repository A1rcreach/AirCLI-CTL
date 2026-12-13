// Package caddy renders the gateway model into Caddyfile site blocks for
// the CTL service's gateway module (port.GatewayRenderer). It is a pure
// translation: the daemon puts the management endpoint in front of the
// sites when it installs the configuration (proxy.apply), and the output
// holds no credential — the console route is a plain reverse proxy to the
// CTL service, which signs users in itself.
package caddy

import (
	"fmt"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/gateway"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// Renderer is the Caddy renderer.
type Renderer struct{}

var _ port.GatewayRenderer = Renderer{}

// ACMEChallengePath is the one prefix port 80 forwards to the CTL service
// (control/server.ACMEChallengePrefix).
const ACMEChallengePath = "/.well-known/acme-challenge/"

// Render translates the model into site blocks. The output is
// deterministic (sites in the given order, routes longest prefix first).
// Caddy never obtains a certificate itself (the composed global block
// turns automatic HTTPS off): a site with a certificate gets an https
// block whose tls line is the daemon's certificate marker ("tls
// airctl-cert <name>": the daemon places the files and puts their paths
// in, the output names no file), and its port 80
// block forwards the ACME challenge prefix to the CTL service and
// redirects everything else to https; a site without one (not issued
// yet) gets no https block at all, and its port 80 block forwards the
// challenge prefix and answers everything else 503, so a first ACME order
// can be validated and nothing is served in clear.
func (Renderer) Render(c gateway.Config) ([]byte, error) {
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
			fmt.Fprintf(&b, "\n%s {\n", hosts("https://"))
			fmt.Fprintf(&b, "\ttls %s %s\n", machineCertMarker, s.Cert)
			for i, rt := range s.Routes {
				if rt.Path == "/" {
					b.WriteString("\thandle {\n")
				} else {
					fmt.Fprintf(&b, "\t@r%d path %s %s/*\n\thandle @r%d {\n", i, rt.Path, rt.Path, i)
				}
				fmt.Fprintf(&b, "\t\treverse_proxy %s\n\t}\n", target(rt.Upstream, c.Console))
			}
			b.WriteString("}\n")
			rest = "\t\tredir https://{host}{uri} permanent\n"
		}
		fmt.Fprintf(&b, "\n%s {\n\thandle %s* {\n\t\treverse_proxy %s\n\t}\n\thandle {\n%s\t}\n}\n",
			hosts("http://"), ACMEChallengePath, target(gateway.ConsoleUpstream, c.Console), rest)
	}
	return []byte(b.String()), nil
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

// machineCertMarker is the daemon's certificate marker
// (domain/machine.GatewayCertMarker; the control plane does not import
// the daemon's domain, a test holds the two equal).
const machineCertMarker = "airctl-cert"
