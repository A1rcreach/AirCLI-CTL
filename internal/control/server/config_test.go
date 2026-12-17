package server

import (
	"strings"
	"testing"
	"time"
)

func TestConfigChoosesTheLinkExplicitly(t *testing.T) {
	unix := `{"allowed_hosts":["ctl.example"],"listen":{"mode":"unix","path":"/run/airctl-ctl/http.sock"},"agent":{"mode":"unix","socket":"/run/airctl/api.sock"},"session_ttl_seconds":3600,"read_only":false}`
	tcp := `{"allowed_hosts":["ctl.example"],"listen":{"mode":"tcp","addr":"127.0.0.1:8099"},"agent":{"mode":"tcp","addr":"10.0.0.5:7443","cert_file":"/aircreach/.airctl/secrets/channels/link.pem"},"session_ttl_seconds":3600,"read_only":false}`
	for _, ok := range []string{unix, tcp} {
		if _, err := Parse([]byte(ok)); err != nil {
			t.Errorf("valid config refused: %v", err)
		}
	}
	bad := map[string]string{
		"tcp without cert": strings.Replace(tcp, `,"cert_file":"/aircreach/.airctl/secrets/channels/link.pem"`, "", 1),
		"tcp no port":      strings.Replace(tcp, `"10.0.0.5:7443"`, `"10.0.0.5"`, 1),
		"relative cert":    strings.Replace(tcp, `"/aircreach/.airctl/secrets/channels/link.pem"`, `"link.pem"`, 1),
		"trust is gone":    strings.Replace(tcp, `"cert_file"`, `"trust":"mutual_tls","cert_file"`, 1),
		"key file is gone": strings.Replace(tcp, `"cert_file"`, `"key_file":"/aircreach/.airctl/secrets/channels/link.key","cert_file"`, 1),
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
		return `{"allowed_hosts":["ctl.example"],"listen":{"mode":"tcp","addr":"127.0.0.1:8099"},"agent":{"mode":"unix","socket":"/run/airctl/api.sock"},"session_ttl_seconds":3600,"read_only":false,"remote_cli":{` + remote + `,"session_ttl_seconds":3600}}`
	}
	mtls := func(listen string) string {
		return cfg(`"listen":"` + listen + `","cert_file":"/aircreach/.airctl/secrets/channels/remote.pem"`)
	}
	for _, ok := range []string{mtls("127.0.0.1:7444"), mtls("[::1]:7444"), mtls("0.0.0.0:7444"), mtls("[::]:7444"), mtls("192.0.2.10:7444"), mtls(":7444")} {
		if _, err := Parse([]byte(ok)); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, bad := range []string{mtls("192.0.2.10"), mtls("ctl.example:7444"), mtls("0.0.0.0:0"),
		cfg(`"listen":"0.0.0.0:7444"`),
		cfg(`"listen":"0.0.0.0:7444","trust":"mutual_tls","cert_file":"/aircreach/.airctl/secrets/channels/remote.pem"`),
		cfg(`"listen":"0.0.0.0:7444","cert_file":"/aircreach/.airctl/secrets/channels/remote.pem","key_file":"/aircreach/.airctl/secrets/channels/remote.key"`),
		cfg(`"listen":"0.0.0.0:7444","cert_file":"remote.pem"`)} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

// The gateway section: absent means no gateway; program defaults to the
// managed program in AirCreach's tree, another one is an absolute clean path
// the operator keeps (its chain is checked at start, trustpath); dir
// defaults to DefaultGatewayDir, grace_seconds (1-300) to
// DefaultGatewayGrace.
func TestGatewayConfig(t *testing.T) {
	cfg := func(gw string) string {
		c := `{"allowed_hosts":["ctl.example"],"listen":{"mode":"tcp","addr":"127.0.0.1:8099"},"agent":{"mode":"unix","socket":"/run/airctl/api.sock"},"session_ttl_seconds":3600,"read_only":false`
		if gw != "" {
			c += `,"gateway":{` + gw + `}`
		}
		return c + "}"
	}
	c, err := Parse([]byte(cfg("")))
	if err != nil || c.Gateway != nil {
		t.Fatalf("absent: %+v %v", c.Gateway, err)
	}
	const managed = "/aircreach/.airctl/programs/gateway"
	c, err = Parse([]byte(cfg(`"grace_seconds":30`)))
	if err != nil || c.Gateway.ProgramPath(managed) != managed || !c.Gateway.Managed(managed) || c.Gateway.GatewayDir() != DefaultGatewayDir || c.Gateway.Grace() != DefaultGatewayGrace {
		t.Fatalf("defaults: %+v %v", c.Gateway, err)
	}
	c, err = Parse([]byte(cfg(`"program":"/aircreach/.airctl/programs/gateway-edge"`)))
	if err != nil || !c.Gateway.Managed(managed) {
		t.Fatalf("managed directory: %+v %v", c.Gateway, err)
	}
	c, err = Parse([]byte(cfg(`"program":"/opt/gw/bin/gateway"`)))
	if err != nil || c.Gateway.ProgramPath(managed) != "/opt/gw/bin/gateway" || c.Gateway.Managed(managed) {
		t.Fatalf("own program: %+v %v", c.Gateway, err)
	}
	c, err = Parse([]byte(cfg(`"program":"/opt/gw/bin/gateway","dir":"/run/airctl-ctl/gw"`)))
	if err != nil || c.Gateway.GatewayDir() != "/run/airctl-ctl/gw" {
		t.Fatalf("dir: %+v %v", c.Gateway, err)
	}
	c, err = Parse([]byte(cfg(`"program":"/opt/gw/bin/gateway","grace_seconds":300`)))
	if err != nil || c.Gateway.Grace() != 300*time.Second {
		t.Fatalf("grace: %+v %v", c.Gateway, err)
	}
	bad := map[string]string{
		"relative program": `"program":"gateway"`,
		"unclean program":  `"program":"/opt/gw/../gateway"`,
		"relative dir":     `"program":"/opt/gw/bin/gateway","dir":"run/gw"`,
		"blank in dir":     `"program":"/opt/gw/bin/gateway","dir":"/run/g w"`,
		"brace in dir":     `"program":"/opt/gw/bin/gateway","dir":"/run/{gw}"`,
		"grace too long":   `"program":"/opt/gw/bin/gateway","grace_seconds":301`,
		"negative grace":   `"program":"/opt/gw/bin/gateway","grace_seconds":-1`,
		"old admin socket": `"program":"/opt/gw/bin/gateway","admin_socket":"/run/gw/admin.sock"`,
	}
	for name, gw := range bad {
		_, err := Parse([]byte(cfg(gw)))
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if name != "old admin socket" && !strings.Contains(err.Error(), "gateway.") {
			t.Errorf("%s: the error does not name the field: %v", name, err)
		}
	}
}
