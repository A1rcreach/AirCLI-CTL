package install

import "testing"

// The daemon's remote_cli section names its trust: the shared link key
// file, or (mutual_tls) the entry's server bundle under /etc/airctl.
func TestRemoteCLISection(t *testing.T) {
	cfg := func(remote string) string {
		return `{"root":"/aircreach","ops_user":"ops","ops_group":"ops","unit_dir":"/etc/systemd/system",
"sshd_config_dir":"/etc/ssh/sshd_config.d","sshd":"/usr/sbin/sshd","ssh_unit":"ssh.service",
"apt_get":"/usr/bin/apt-get","socket":"/run/airctl/api.sock","web":{"delegate_user":"airctl-ctl","link":{"mode":"unix"}},"remote_cli":` + remote + "}"
	}
	for _, ok := range []string{`{"trust":"shared_secret","key_file":"/etc/airctl/remote.key"}`, `{"trust":"mutual_tls","cert_file":"/etc/airctl/remote.pem"}`} {
		if _, err := ParseConfig([]byte(cfg(ok))); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, bad := range []string{`{"key_file":"/etc/airctl/remote.key"}`, `{"trust":"mutual_tls","cert_file":"/tmp/remote.pem"}`,
		`{"trust":"mutual_tls","cert_file":"/etc/airctl/remote.pem","key_file":"/etc/airctl/remote.key"}`,
		`{"trust":"shared_secret","key_file":"/etc/airctl/remote.key","cert_file":"/etc/airctl/remote.pem"}`, `{"trust":"mutual_tls"}`} {
		if _, err := ParseConfig([]byte(cfg(bad))); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}
