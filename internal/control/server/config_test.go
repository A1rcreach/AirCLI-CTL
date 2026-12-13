package server

import (
	"strings"
	"testing"
)

func TestConfigChoosesTheLinkExplicitly(t *testing.T) {
	unix := `{"allowed_hosts":["ctl.example"],"listen":{"mode":"unix","path":"/run/airctl-ctl/http.sock","group":"caddy"},"daemon":{"mode":"unix","socket":"/run/airctl/api.sock"},"session_ttl_seconds":3600,"read_only":false}`
	tcp := `{"allowed_hosts":["ctl.example"],"listen":{"mode":"tcp","addr":"127.0.0.1:8099"},"daemon":{"mode":"tcp","addr":"127.0.0.1:7443","trust":"shared_secret","key_file":"/etc/airctl/link.key"},"session_ttl_seconds":3600,"read_only":false}`
	mtls := strings.Replace(tcp, `"127.0.0.1:7443","trust":"shared_secret","key_file":"/etc/airctl/link.key"`, `"10.0.0.5:7443","trust":"mutual_tls","cert_file":"/etc/airctl/link.pem"`, 1)
	for _, ok := range []string{unix, tcp, mtls} {
		if _, err := Parse([]byte(ok)); err != nil {
			t.Errorf("valid config refused: %v", err)
		}
	}
	bad := map[string]string{
		"tcp without trust": strings.Replace(tcp, `,"trust":"shared_secret"`, "", 1),
		"mtls without cert": strings.Replace(tcp, `"shared_secret"`, `"mutual_tls"`, 1),
		"mtls with key":     strings.Replace(mtls, `"cert_file"`, `"key_file":"/etc/airctl/link.key","cert_file"`, 1),
		"mtls no port":      strings.Replace(mtls, `"10.0.0.5:7443"`, `"10.0.0.5"`, 1),
		"secret with cert":  strings.Replace(tcp, `"key_file"`, `"cert_file":"/etc/airctl/link.pem","key_file"`, 1),
		"relative cert":     strings.Replace(mtls, `"/etc/airctl/link.pem"`, `"link.pem"`, 1),
		"tcp not loopback":  strings.Replace(tcp, `"127.0.0.1:7443"`, `"0.0.0.0:7443"`, 1),
		"no daemon mode":    strings.Replace(unix, `"mode":"unix","socket"`, `"socket"`, 1),
		"unix with key":     strings.Replace(unix, `"socket":"/run/airctl/api.sock"`, `"socket":"/run/airctl/api.sock","key_file":"/x"`, 1),
		"relative key":      strings.Replace(tcp, `"/etc/airctl/link.key"`, `"link.key"`, 1),
		"unknown field":     strings.Replace(unix, `{"allowed_hosts"`, `{"x":1,"allowed_hosts"`, 1),
		"no hosts":          strings.Replace(unix, `["ctl.example"]`, `[]`, 1),
	}
	for name, c := range bad {
		if _, err := Parse([]byte(c)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The remote CLI listener: the shared secret is for loopback only
// (remote hosts reach it through an SSH tunnel); mutual TLS listens on
// any address, with the entry's server bundle and no key file.
func TestRemoteListen(t *testing.T) {
	cfg := func(remote string) string {
		return `{"allowed_hosts":["ctl.example"],"listen":{"mode":"tcp","addr":"127.0.0.1:8099"},"daemon":{"mode":"unix","socket":"/run/airctl/api.sock"},"session_ttl_seconds":3600,"read_only":false,"remote_cli":{` + remote + `,"session_ttl_seconds":3600}}`
	}
	secret := func(listen string) string {
		return cfg(`"listen":"` + listen + `","trust":"shared_secret","key_file":"/etc/airctl/remote.key"`)
	}
	mtls := func(listen string) string {
		return cfg(`"listen":"` + listen + `","trust":"mutual_tls","cert_file":"/etc/airctl/remote.pem"`)
	}
	for _, ok := range []string{secret("127.0.0.1:7444"), secret("[::1]:7444"), mtls("0.0.0.0:7444"), mtls("[::]:7444"), mtls("192.0.2.10:7444"), mtls(":7444")} {
		if _, err := Parse([]byte(ok)); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, bad := range []string{secret("0.0.0.0:7444"), secret("[::]:7444"), secret("192.0.2.10:7444"), secret("ctl.example:7444"), secret(":7444"),
		mtls("192.0.2.10"), mtls("ctl.example:7444"), mtls("0.0.0.0:0"),
		cfg(`"listen":"0.0.0.0:7444","trust":"mutual_tls","cert_file":"/etc/airctl/remote.pem","key_file":"/etc/airctl/remote.key"`),
		cfg(`"listen":"127.0.0.1:7444","trust":"shared_secret","key_file":"/etc/airctl/remote.key","cert_file":"/etc/airctl/remote.pem"`),
		cfg(`"listen":"127.0.0.1:7444","key_file":"/etc/airctl/remote.key"`),
		cfg(`"listen":"0.0.0.0:7444","trust":"mutual_tls","cert_file":"remote.pem"`)} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}
