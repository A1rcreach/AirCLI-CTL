package server

import (
	"strings"
	"testing"
)

func TestConfigChoosesTheLinkExplicitly(t *testing.T) {
	unix := `{"allowed_hosts":["ctl.example"],"listen":{"mode":"unix","path":"/run/airctl-ctl/http.sock","group":"caddy"},"daemon":{"mode":"unix","socket":"/run/airctl/api.sock"},"session_ttl_seconds":3600,"read_only":false}`
	tcp := `{"allowed_hosts":["ctl.example"],"listen":{"mode":"tcp","addr":"127.0.0.1:8099"},"daemon":{"mode":"tcp","addr":"10.0.0.5:7443","cert_file":"/etc/airctl/link.pem"},"session_ttl_seconds":3600,"read_only":false}`
	for _, ok := range []string{unix, tcp} {
		if _, err := Parse([]byte(ok)); err != nil {
			t.Errorf("valid config refused: %v", err)
		}
	}
	bad := map[string]string{
		"tcp without cert": strings.Replace(tcp, `,"cert_file":"/etc/airctl/link.pem"`, "", 1),
		"tcp no port":      strings.Replace(tcp, `"10.0.0.5:7443"`, `"10.0.0.5"`, 1),
		"relative cert":    strings.Replace(tcp, `"/etc/airctl/link.pem"`, `"link.pem"`, 1),
		"trust is gone":    strings.Replace(tcp, `"cert_file"`, `"trust":"mutual_tls","cert_file"`, 1),
		"key file is gone": strings.Replace(tcp, `"cert_file"`, `"key_file":"/etc/airctl/link.key","cert_file"`, 1),
		"no daemon mode":   strings.Replace(unix, `"mode":"unix","socket"`, `"socket"`, 1),
		"unix with cert":   strings.Replace(unix, `"socket":"/run/airctl/api.sock"`, `"socket":"/run/airctl/api.sock","cert_file":"/x"`, 1),
		"unknown field":    strings.Replace(unix, `{"allowed_hosts"`, `{"x":1,"allowed_hosts"`, 1),
		"no hosts":         strings.Replace(unix, `["ctl.example"]`, `[]`, 1),
	}
	for name, c := range bad {
		if _, err := Parse([]byte(c)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The remote CLI listener: mutual TLS on any address, with the entry's
// server bundle.
func TestRemoteListen(t *testing.T) {
	cfg := func(remote string) string {
		return `{"allowed_hosts":["ctl.example"],"listen":{"mode":"tcp","addr":"127.0.0.1:8099"},"daemon":{"mode":"unix","socket":"/run/airctl/api.sock"},"session_ttl_seconds":3600,"read_only":false,"remote_cli":{` + remote + `,"session_ttl_seconds":3600}}`
	}
	mtls := func(listen string) string {
		return cfg(`"listen":"` + listen + `","cert_file":"/etc/airctl/remote.pem"`)
	}
	for _, ok := range []string{mtls("127.0.0.1:7444"), mtls("[::1]:7444"), mtls("0.0.0.0:7444"), mtls("[::]:7444"), mtls("192.0.2.10:7444"), mtls(":7444")} {
		if _, err := Parse([]byte(ok)); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, bad := range []string{mtls("192.0.2.10"), mtls("ctl.example:7444"), mtls("0.0.0.0:0"),
		cfg(`"listen":"0.0.0.0:7444"`),
		cfg(`"listen":"0.0.0.0:7444","trust":"mutual_tls","cert_file":"/etc/airctl/remote.pem"`),
		cfg(`"listen":"0.0.0.0:7444","cert_file":"/etc/airctl/remote.pem","key_file":"/etc/airctl/remote.key"`),
		cfg(`"listen":"0.0.0.0:7444","cert_file":"remote.pem"`)} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

// The gateway section: absent means the defaults; admin_socket is an
// absolute clean path that fits the gateway's "admin unix/<path>|mode"
// line (no blanks, quotes, braces or |); tls_addr is a loopback
// address with a port, where the health check reaches the gateway.
func TestGatewayConfig(t *testing.T) {
	cfg := func(gw string) string {
		c := `{"allowed_hosts":["ctl.example"],"listen":{"mode":"tcp","addr":"127.0.0.1:8099"},"daemon":{"mode":"unix","socket":"/run/airctl/api.sock"},"session_ttl_seconds":3600,"read_only":false`
		if gw != "" {
			c += `,"gateway":{` + gw + `}`
		}
		return c + "}"
	}
	c, err := Parse([]byte(cfg("")))
	if err != nil {
		t.Fatal(err)
	}
	if c.GatewayAdmin() != DefaultGatewayAdminSocket || c.GatewayTLS() != DefaultGatewayTLSAddr {
		t.Fatalf("defaults: %q %q", c.GatewayAdmin(), c.GatewayTLS())
	}
	c, err = Parse([]byte(cfg(`"admin_socket":"/run/gw/admin.sock","tls_addr":"127.0.0.1:8443"`)))
	if err != nil {
		t.Fatal(err)
	}
	if c.GatewayAdmin() != "/run/gw/admin.sock" || c.GatewayTLS() != "127.0.0.1:8443" {
		t.Fatalf("configured: %q %q", c.GatewayAdmin(), c.GatewayTLS())
	}
	for _, good := range []string{`"admin_socket":"/run/airctl-gateway/admin.sock"`, `"tls_addr":"[::1]:443"`, `"tls_addr":"127.0.0.2:443"`} {
		if _, err := Parse([]byte(cfg(good))); err != nil {
			t.Errorf("%s refused: %v", good, err)
		}
	}
	bad := map[string]string{
		"relative socket":      `"admin_socket":"run/gw/admin.sock"`,
		"unclean socket":       `"admin_socket":"/run/gw/../admin.sock"`,
		"trailing slash":       `"admin_socket":"/run/gw/"`,
		"blank in socket":      `"admin_socket":"/run/gw/ad min.sock"`,
		"tab in socket":        `"admin_socket":"/run/gw/ad\tmin.sock"`,
		"mode in socket":       `"admin_socket":"/run/gw/admin.sock|0666"`,
		"quote in socket":      `"admin_socket":"/run/gw/ad\"min.sock"`,
		"apostrophe in socket": `"admin_socket":"/run/gw/ad'min.sock"`,
		"brace in socket":      `"admin_socket":"/run/gw/{admin}.sock"`,
		"any address":          `"tls_addr":"0.0.0.0:443"`,
		"remote address":       `"tls_addr":"192.0.2.10:443"`,
		"host name":            `"tls_addr":"localhost:443"`,
		"no port":              `"tls_addr":"127.0.0.1"`,
		"port zero":            `"tls_addr":"127.0.0.1:0"`,
		"unknown field":        `"admin":"/run/gw/admin.sock"`,
	}
	for name, gw := range bad {
		_, err := Parse([]byte(cfg(gw)))
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if name != "unknown field" && !strings.Contains(err.Error(), "gateway.") {
			t.Errorf("%s: the error does not name the field: %v", name, err)
		}
	}
}
