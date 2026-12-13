package machine

import (
	"slices"
	"strings"
	"testing"
)

// The floor of the CTL service's site blocks accepts what the renderer
// writes and names the certificates of its markers; anything that could
// have the gateway read a file or the environment is refused.
func TestCheckGatewaySites(t *testing.T) {
	good := "\nhttps://web.example.org, https://www.example.org {\n\ttls airctl-cert web\n\t@r0 path /api /api/*\n\thandle @r0 {\n\t\treverse_proxy unix//run/app.sock\n\t}\n\thandle {\n\t\treverse_proxy 127.0.0.1:8080\n\t}\n}\n" +
		"\nhttp://web.example.org {\n\thandle /.well-known/acme-challenge/* {\n\t\treverse_proxy 127.0.0.1:9000\n\t}\n\thandle {\n\t\tredir https://{host}{uri} permanent\n\t}\n}\n" +
		"\nhttp://new.example.org {\n\thandle {\n\t\trespond \"no certificate for this site yet\" 503\n\t}\n}\n" +
		"\nhttps://b.example.org {\n\ttls airctl-cert api\n}\n\nhttps://c.example.org {\n\ttls airctl-cert web\n}\n"
	certs, err := CheckGatewaySites(good)
	if err != nil || !slices.Equal(certs, []string{"api", "web"}) {
		t.Fatalf("renderer output: %v %v", certs, err)
	}
	site := func(line string) string { return "\nhttps://x.example.org {\n\t" + line + "\n}\n" }
	for _, bad := range []string{
		site("tls /etc/ssl/x.crt /etc/ssl/x.key"),
		site("tls airctl-cert ../../etc"),
		site("tls airctl-cert Web"),
		site("tls airctl-cert web extra"),
		site("tls internal"),
		site("tls {"),
		site("tls airctl-cert"),
		site("tls {env.CERT} {env.KEY}"),
		site("tls {file./etc/shadow} key"),
		site("load_pem x y"),
		site("import /etc/shadow"),
		site("import snippet"),
		site("root * /etc"),
		site("file_server"),
		site("respond {file./etc/shadow} 200"),
		site("respond \"{env.SECRET}\" 200"),
		site("respond {$HOME} 200"),
		site("reverse_proxy {env.UPSTREAM}"),
		site("redir https://{file./etc/passwd} permanent"),
		site("handle {env.X} {"),
		site("log {\n\t\toutput file /etc/cron.d/x\n\t}"),
		"{\n\tadmin localhost:2019\n}\n",
		site("admin off"),
		"\n{env.HOST} {\n}\n",
		"\nimport /etc/caddy/*\n",
	} {
		if _, err := CheckGatewaySites(bad); err == nil {
			t.Errorf("accepted: %q", strings.TrimSpace(bad))
		}
	}
}
