package caddy

import (
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/gateway"
)

// The rendered sites hold no credential; port 80 forwards only the ACME
// challenge prefix (everything else is redirected to https).
func TestRenderIsPlainProxyWithoutCredentials(t *testing.T) {
	cfg := gateway.Config{Console: gateway.Console{Socket: "/run/airctl-ctl/http.sock"}, Sites: []gateway.Site{{
		Name: "ctl", Hosts: []string{"ctl.example.org"}, Cert: "ctl",
		Routes: []gateway.Route{{Path: "/", Upstream: gateway.ConsoleUpstream}, {Path: "/grafana", Upstream: "127.0.0.1:3000"}},
	}}}
	out, err := renderSites(cfg, 443)
	if err != nil {
		t.Fatal(err)
	}
	want := "\nhttps://ctl.example.org {\n\tbind fd/4 fd/5\n" +
		"\ttls airctl-cert ctl\n" +
		"\t@r0 path /grafana /grafana/*\n\thandle @r0 {\n\t\trequest_header -Remote-User\n\t\trequest_header -Remote-Groups\n\t\trequest_header -Remote-Email\n\t\treverse_proxy 127.0.0.1:3000\n\t}\n" +
		"\thandle {\n\t\treverse_proxy unix//run/airctl-ctl/http.sock\n\t}\n}\n" +
		// port 80: the ACME challenge prefix alone reaches the control service
		"\nhttp://ctl.example.org {\n\tbind fd/3\n\thandle /.well-known/acme-challenge/* {\n\t\treverse_proxy unix//run/airctl-ctl/http.sock\n\t}\n" +
		"\thandle {\n\t\tredir https://{host}{uri} permanent\n\t}\n}\n"
	if string(out) != want {
		t.Fatalf("render:\n%s\nwant:\n%s", out, want)
	}
	for _, s := range []string{"forward_auth", "header_up", "tls_client_auth", "admin"} {
		if strings.Contains(string(out), s) {
			t.Errorf("gateway config carries %s", s)
		}
	}
	cfg.Console = gateway.Console{}
	if _, err := renderSites(cfg, 443); err == nil {
		t.Error("console route without the control service accepted")
	}
	cfg.Console = gateway.Console{Addr: "10.0.0.5:8099"}
	if _, err := renderSites(cfg, 443); err == nil {
		t.Error("non-loopback control service address accepted")
	}
}

func TestRenderSSOForwardAuth(t *testing.T) {
	cfg := gateway.Config{
		Console: gateway.Console{Socket: "/run/airctl-ctl/http.sock"},
		Sites: []gateway.Site{{
			Name: "app", Hosts: []string{"app.example.org"}, Cert: "app",
			Routes: []gateway.Route{{
				Path:     "/",
				Upstream: "127.0.0.1:8080",
				Auth:     &gateway.RouteAuth{Required: true, Groups: []string{"ops", "eng"}},
			}},
		}},
	}
	out, err := renderSites(cfg, 443)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, want := range []string{
		"forward_auth unix//run/airctl-ctl/http.sock {",
		"uri /sso/forward-auth",
		"copy_headers Remote-User Remote-Groups Remote-Email",
		`header_up X-AirCreach-SSO-Groups "ops,eng"`,
		"reverse_proxy 127.0.0.1:8080",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in:\n%s", want, s)
		}
	}
}

// A site without a certificate (none issued yet) gets no https block: only
// port 80 with the challenge prefix, everything else 503. Every https block
// carries a tls line naming placed files, so Caddy never has a site it
// would obtain a certificate for.
func TestRenderSiteWithoutCertificate(t *testing.T) {
	cfg := gateway.Config{Console: gateway.Console{Socket: "/run/airctl-ctl/http.sock"}, Sites: []gateway.Site{
		{Name: "new", Hosts: []string{"new.example.org", "www.example.org"}, Routes: []gateway.Route{{Path: "/", Upstream: "127.0.0.1:3000"}}},
		{Name: "ctl", Hosts: []string{"ctl.example.org"}, Cert: "ctl", Routes: []gateway.Route{{Path: "/", Upstream: gateway.ConsoleUpstream}}},
	}}
	out, err := renderSites(cfg, 443)
	if err != nil {
		t.Fatal(err)
	}
	want := "\nhttp://new.example.org, http://www.example.org {\n\tbind fd/3\n\thandle /.well-known/acme-challenge/* {\n\t\treverse_proxy unix//run/airctl-ctl/http.sock\n\t}\n" +
		"\thandle {\n\t\trespond \"no certificate for this site yet\" 503\n\t}\n}\n"
	if !strings.HasPrefix(string(out), want) {
		t.Fatalf("render:\n%s\nwant prefix:\n%s", out, want)
	}
	if strings.Contains(string(out), "127.0.0.1:3000") || strings.Contains(string(out), "https://new.") {
		t.Fatal("a site without a certificate is served")
	}
	blocks := strings.Split(string(out), "\n\n")
	for _, bl := range blocks {
		if strings.HasPrefix(strings.TrimSpace(bl), "https://") != strings.Contains(bl, "\ttls airctl-cert ") {
			t.Errorf("block without its own certificate files:\n%s", bl)
		}
		if h := strings.TrimSpace(bl); h != "" && !strings.HasPrefix(h, "https://") && !strings.HasPrefix(h, "http://") {
			t.Errorf("block without an explicit scheme:\n%s", bl)
		}
	}
}

// An https listener on another port than 443 (web.gateway_listen.https
// ":320") is named in the port 80 redirect.
func TestRenderRedirectNamesHTTPSPort(t *testing.T) {
	cfg := gateway.Config{Console: gateway.Console{Socket: "/run/airctl-ctl/http.sock"}, Sites: []gateway.Site{{
		Name: "ctl", Hosts: []string{"ctl.example.org"}, Cert: "ctl", Routes: []gateway.Route{{Path: "/", Upstream: gateway.ConsoleUpstream}},
	}}}
	for port, want := range map[int]string{320: "redir https://{host}:320{uri} permanent", 443: "redir https://{host}{uri} permanent", 0: "redir https://{host}{uri} permanent"} {
		out, err := renderSites(cfg, port)
		if err != nil || !strings.Contains(string(out), want) {
			t.Fatalf("port %d: %v\n%s", port, err, out)
		}
	}
}
