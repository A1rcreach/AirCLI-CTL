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

// Render translates the model into site blocks. The output is
// deterministic (sites in the given order, routes longest prefix first). A
// site's certificate files come from the certificate module through
// systemd credentials.
func (Renderer) Render(c gateway.Config) ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	var b strings.Builder
	for _, s := range c.Sites {
		fmt.Fprintf(&b, "\n%s {\n", strings.Join(s.Hosts, ", "))
		if s.Cert != "" {
			fmt.Fprintf(&b, "\ttls {$CREDENTIALS_DIRECTORY}/cert-%s.crt {$CREDENTIALS_DIRECTORY}/cert-%s.key\n", s.Cert, s.Cert)
		}
		for i, rt := range s.Routes {
			if rt.Path == "/" {
				b.WriteString("\thandle {\n")
			} else {
				fmt.Fprintf(&b, "\t@r%d path %s %s/*\n\thandle @r%d {\n", i, rt.Path, rt.Path, i)
			}
			fmt.Fprintf(&b, "\t\treverse_proxy %s\n\t}\n", target(rt.Upstream, c.Console))
		}
		b.WriteString("}\n")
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
