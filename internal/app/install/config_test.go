package install

import (
	"strings"
	"testing"
)

func TestConfigValidate(t *testing.T) {
	c := DefaultConfig()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.Root = "relative"
	if err := c.Validate(); err == nil {
		t.Fatal("relative root accepted")
	}
}

func TestRenderServiceRejectsUnsafePaths(t *testing.T) {
	if _, err := RenderService("/usr/local/lib/airctl/airctl-1 ; rm", ConfigPath); err == nil {
		t.Fatal("unsafe binary path accepted")
	}
	s, err := RenderService("/usr/local/lib/airctl/airctl-1.0.0", ConfigPath)
	if err != nil || s == "" {
		t.Fatal(err)
	}
}

func TestParseConfigStrict(t *testing.T) {
	full := `{"root":"/aircreach","ops_user":"ops","ops_group":"ops","unit_dir":"/etc/systemd/system",
"sshd_config_dir":"/etc/ssh/sshd_config.d","sshd":"/usr/sbin/sshd","ssh_unit":"ssh.service",
"apt_get":"/usr/bin/apt-get","socket":"/run/airctl/api.sock"`
	if c, err := ParseConfig([]byte(full + `}`)); err != nil || c.Log.Level != "info" {
		t.Fatalf("valid config: %v %+v", err, c)
	}
	for name, body := range map[string]string{
		"empty":         "  ",
		"not an object": `[1]`,
		"unknown field": full + `,"bus2":"x"}`,
		"repeated":      full + `,"root":"/x"}`,
		"trailing":      full + `} {}`,
		"garbage":       full + `} x`,
		"missing":       `{"root":"/aircreach"}`,
		"bad level":     full + `,"log":{"level":"loud"}}`,
		"bad type":      full + `,"reconcile_interval_seconds":"60"}`,
		"range":         full + `,"reconcile_interval_seconds":-1}`,
		"channel":       full + `,"notify_channels":["email"]}`,
		"relative":      strings.Replace(full, `"/aircreach"`, `"aircreach"`, 1) + `}`,
	} {
		if _, err := ParseConfig([]byte(body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	_, err := ParseConfig([]byte(strings.Replace(full, `"ops_user":"ops"`, `"ops_user":"Bad User"`, 1) + `,"log":{"level":"x"}}`))
	if err == nil || !strings.Contains(err.Error(), "ops_user") || !strings.Contains(err.Error(), "log.level") {
		t.Fatalf("all problems reported with their field: %v", err)
	}
}

func TestWebSection(t *testing.T) {
	full := `{"root":"/aircreach","ops_user":"ops","ops_group":"ops","unit_dir":"/etc/systemd/system",
"sshd_config_dir":"/etc/ssh/sshd_config.d","sshd":"/usr/sbin/sshd","ssh_unit":"ssh.service",
"apt_get":"/usr/bin/apt-get","socket":"/run/airctl/api.sock","web":`
	unix := `{"delegate_user":"airctl-ctl","ctl_unit":"airctl-ctl.service","session_ttl_seconds":28800,"read_only":false,"link":{"mode":"unix"}}`
	tcp := `{"delegate_user":"airctl-ctl","ctl_unit":"airctl-ctl.service","session_ttl_seconds":28800,"read_only":true,"link":{"mode":"tcp","listen":"127.0.0.1:7443","trust":"shared_secret","key_file":"/etc/airctl/link.key"}}`
	for _, w := range []string{unix, tcp} {
		if _, err := ParseConfig([]byte(full + w + "}")); err != nil {
			t.Errorf("valid web section refused: %v", err)
		}
	}
	for name, w := range map[string]string{
		"tcp without trust": strings.Replace(tcp, `,"trust":"shared_secret"`, "", 1),
		"tcp mutual tls":    strings.Replace(tcp, `"shared_secret"`, `"mutual_tls"`, 1),
		"tcp public listen": strings.Replace(tcp, "127.0.0.1", "0.0.0.0", 1),
		"unix with listen":  strings.Replace(unix, `"mode":"unix"`, `"mode":"unix","listen":"127.0.0.1:1"`, 1),
		"no link mode":      strings.Replace(unix, `"mode":"unix"`, "", 1),
		"read_only missing": strings.Replace(unix, `"read_only":false,`, "", 1),
		"delegate is root":  strings.Replace(unix, "airctl-ctl", "root", 1),
		"delegate is ops":   strings.Replace(unix, "airctl-ctl", "ops", 1),
		"ttl too short":     strings.Replace(unix, "28800", "10", 1),
	} {
		if _, err := ParseConfig([]byte(full + w + "}")); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestGatewaySection(t *testing.T) {
	full := `{"root":"/aircreach","ops_user":"ops","ops_group":"ops","unit_dir":"/etc/systemd/system",
"sshd_config_dir":"/etc/ssh/sshd_config.d","sshd":"/usr/sbin/sshd","ssh_unit":"ssh.service",
"apt_get":"/usr/bin/apt-get","socket":"/run/airctl/api.sock","gateway":`
	ok := `{"admin_socket":"/run/caddy/admin.sock","config":"/etc/caddy/airctl.caddyfile","unit":"caddy.service","console_socket":"/run/airctl-ctl/http.sock"}`
	if _, err := ParseConfig([]byte(full + ok + "}")); err != nil {
		t.Fatalf("valid gateway section refused: %v", err)
	}
	for name, g := range map[string]string{
		"both console targets": strings.Replace(ok, "}", `,"console_addr":"127.0.0.1:8099"}`, 1),
		"no console target":    strings.Replace(ok, `,"console_socket":"/run/airctl-ctl/http.sock"`, "", 1),
		"public console addr":  strings.Replace(ok, `"console_socket":"/run/airctl-ctl/http.sock"`, `"console_addr":"0.0.0.0:8099"`, 1),
		"relative admin":       strings.Replace(ok, "/run/caddy/admin.sock", "admin.sock", 1),
		"no admin socket":      strings.Replace(ok, `"admin_socket":"/run/caddy/admin.sock",`, "", 1),
		"unknown field":        strings.Replace(ok, "{", `{"caddy":"/usr/bin/caddy",`, 1),
	} {
		if _, err := ParseConfig([]byte(full + g + "}")); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
