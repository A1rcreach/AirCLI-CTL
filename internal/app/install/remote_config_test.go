package install

import "testing"

// The host agent's remote_cli section names the entry's server bundle, under
// <root>/.airctl/etc.
func TestRemoteCLISection(t *testing.T) {
	cfg := func(remote string) string {
		return `{"root":"/aircreach","ops_user":"ops","ops_group":"ops","unit_dir":"/etc/systemd/system",
"sshd_config_dir":"/etc/ssh/sshd_config.d","sshd":"/usr/sbin/sshd","ssh_unit":"ssh.service",
"apt_get":"/usr/bin/apt-get","socket":"/run/airctl/api.sock","web":{"delegate_user":"airctl-ctl","channel":{"mode":"unix"}},"remote_cli":` + remote + "}"
	}
	for _, ok := range []string{`{"cert_file":"/aircreach/.airctl/secrets/channels/remote.pem"}`} {
		if _, err := ParseConfig([]byte(cfg(ok))); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, bad := range []string{`{}`, `{"cert_file":"/tmp/remote.pem"}`, `{"trust":"mutual_tls","cert_file":"/aircreach/.airctl/secrets/channels/remote.pem"}`,
		`{"cert_file":"/aircreach/.airctl/secrets/channels/remote.pem","key_file":"/aircreach/.airctl/secrets/channels/remote.key"}`} {
		if _, err := ParseConfig([]byte(cfg(bad))); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}
