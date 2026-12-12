package server

import (
	"strings"
	"testing"
)

func TestConfigChoosesTheLinkExplicitly(t *testing.T) {
	unix := `{"allowed_hosts":["ctl.example"],"listen":{"mode":"unix","path":"/run/airctl-ctl/http.sock","group":"caddy"},"daemon":{"mode":"unix","socket":"/run/airctl/api.sock"},"session_ttl_seconds":3600,"read_only":false}`
	tcp := `{"allowed_hosts":["ctl.example"],"listen":{"mode":"tcp","addr":"127.0.0.1:8099"},"daemon":{"mode":"tcp","addr":"127.0.0.1:7443","trust":"shared_secret","key_file":"/etc/airctl/link.key"},"session_ttl_seconds":3600,"read_only":false}`
	for _, ok := range []string{unix, tcp} {
		if _, err := Parse([]byte(ok)); err != nil {
			t.Errorf("valid config refused: %v", err)
		}
	}
	bad := map[string]string{
		"tcp without trust": strings.Replace(tcp, `,"trust":"shared_secret"`, "", 1),
		"tcp mutual tls":    strings.Replace(tcp, `"shared_secret"`, `"mutual_tls"`, 1),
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
