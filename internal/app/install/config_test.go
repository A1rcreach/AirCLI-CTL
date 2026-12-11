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
