package install

import (
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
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
	unix := `{"delegate_user":"airctl-ctl","link":{"mode":"unix"}}`
	tcp := `{"delegate_user":"airctl-ctl","ctl_unit":"airctl-ctl.service","link":{"mode":"tcp","listen":"127.0.0.1:7443","trust":"shared_secret","key_file":"/etc/airctl/link.key"}}`
	mtls := strings.Replace(tcp, `"127.0.0.1:7443","trust":"shared_secret","key_file":"/etc/airctl/link.key"`, `"0.0.0.0:7443","trust":"mutual_tls","cert_file":"/etc/airctl/link.pem"`, 1)
	if c, err := ParseConfig([]byte(full + mtls + "}")); err != nil {
		t.Errorf("mutual_tls link refused: %v", err)
	} else if c.Web.Link.CertFile != "/etc/airctl/link.pem" {
		t.Errorf("cert_file %q", c.Web.Link.CertFile)
	}
	for w, unit := range map[string]string{unix: DefaultCTLUnit, tcp: "airctl-ctl.service"} {
		c, err := ParseConfig([]byte(full + w + "}"))
		if err != nil {
			t.Errorf("valid web section refused: %v", err)
		} else if c.Web.CTLUnit != unit {
			t.Errorf("ctl_unit %q, want %q", c.Web.CTLUnit, unit)
		}
	}
	if DefaultCTLUnit != "airctl.service" || ServiceUnit != "airctld.service" || SocketUnit != "airctld.socket" {
		t.Errorf("unit names %s %s %s", DefaultCTLUnit, ServiceUnit, SocketUnit)
	}
	for name, w := range map[string]string{
		"tcp without trust": strings.Replace(tcp, `,"trust":"shared_secret"`, "", 1),
		"mtls without cert": strings.Replace(tcp, `"shared_secret"`, `"mutual_tls"`, 1),
		"mtls with key":     strings.Replace(mtls, `"cert_file"`, `"key_file":"/etc/airctl/link.key","cert_file"`, 1),
		"mtls cert outside": strings.Replace(mtls, `"/etc/airctl/link.pem"`, `"/tmp/link.pem"`, 1),
		"secret with cert":  strings.Replace(tcp, `"key_file"`, `"cert_file":"/etc/airctl/link.pem","key_file"`, 1),
		"unix with cert":    strings.Replace(unix, `"mode":"unix"`, `"mode":"unix","cert_file":"/etc/airctl/link.pem"`, 1),
		"tcp public listen": strings.Replace(tcp, "127.0.0.1", "0.0.0.0", 1),
		"unix with listen":  strings.Replace(unix, `"mode":"unix"`, `"mode":"unix","listen":"127.0.0.1:1"`, 1),
		"no link mode":      strings.Replace(unix, `"mode":"unix"`, "", 1),
		"delegate is root":  strings.Replace(unix, "airctl-ctl", "root", 1),
		"delegate is ops":   strings.Replace(unix, "airctl-ctl", "ops", 1),
		"session ttl here":  strings.Replace(unix, `"link"`, `"session_ttl_seconds":3600,"link"`, 1), // the CTL service's own setting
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
	ok := `{"config":"/etc/gw/startup","program":"/usr/bin/gw","args":["run","--config","/etc/gw/startup"],"runtime_dir":"airctl-gateway","user":"gw","unit":"gw.service"}`
	if _, err := ParseConfig([]byte(full + ok + "}")); err != nil {
		t.Fatalf("valid gateway section refused: %v", err)
	}
	c, err := ParseConfig([]byte(full + strings.Replace(ok, `,"unit":"gw.service"`, "", 1) + "}"))
	if err != nil || c.Gateway.Unit != "airctl-gateway.service" || c.Gateway.Group != "airctl-gateway" {
		t.Fatalf("gateway defaults: %v %v", c.Gateway, err)
	}
	for name, g := range map[string]string{
		"console socket (the CTL service's)":    strings.Replace(ok, "}", `,"console_socket":"/run/airctl-ctl/http.sock"}`, 1),
		"management socket (the CTL service's)": strings.Replace(ok, "}", `,"admin_socket":"/run/gw/admin.sock"}`, 1),
		"no program":                            strings.Replace(ok, `"program":"/usr/bin/gw",`, "", 1),
		"no user":                               strings.Replace(ok, `"user":"gw",`, "", 1),
		"no runtime directory":                  strings.Replace(ok, `"runtime_dir":"airctl-gateway",`, "", 1),
		"runtime directory path":                strings.Replace(ok, `"airctl-gateway"`, `"/run/x"`, 1),
		"argument with a blank":                 strings.Replace(ok, `"run",`, `"run x",`, 1),
		"empty argument":                        strings.Replace(ok, `"run",`, `"",`, 1),
		"group root":                            strings.Replace(ok, "}", `,"group":"root"}`, 1),
		"group ops":                             strings.Replace(ok, "}", `,"group":"ops"}`, 1),
		"unknown field":                         strings.Replace(ok, "{", `{"proxy":"/usr/bin/gw",`, 1),
	} {
		if _, err := ParseConfig([]byte(full + g + "}")); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// placement.root is one tmpfs directory /run/<dir>/<name>; the placed
// files belong to placement.user, never root or ops.
func TestPlacementSection(t *testing.T) {
	full := strings.TrimSuffix(validConfig, "}") + `,"placement":`
	ok := `{"root":"/run/airctl-gateway/certs","user":"gw"}`
	c, err := ParseConfig([]byte(full + ok + "}"))
	if err != nil || c.Placement.Root != "/run/airctl-gateway/certs" || c.Placement.User != "gw" {
		t.Fatalf("valid placement section: %+v %v", c.Placement, err)
	}
	for name, p := range map[string]string{
		"outside /run":   strings.Replace(ok, "/run/airctl-gateway/certs", "/etc/certs/x", 1),
		"too shallow":    strings.Replace(ok, "/run/airctl-gateway/certs", "/run/certs", 1),
		"too deep":       strings.Replace(ok, "/run/airctl-gateway/certs", "/run/a/b/certs", 1),
		"not normalized": strings.Replace(ok, "/run/airctl-gateway/certs", "/run/airctl-gateway/../certs", 1),
		"root user":      strings.Replace(ok, `"gw"`, `"root"`, 1),
		"ops user":       strings.Replace(ok, `"gw"`, `"ops"`, 1),
		"owner mode":     strings.Replace(ok, "}", `,"mode":"0644"}`, 1),
	} {
		if _, err := ParseConfig([]byte(full + p + "}")); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

const validConfig = `{"root":"/aircreach","ops_user":"ops","ops_group":"ops","unit_dir":"/etc/systemd/system",
"sshd_config_dir":"/etc/ssh/sshd_config.d","sshd":"/usr/sbin/sshd","ssh_unit":"ssh.service",
"apt_get":"/usr/bin/apt-get","socket":"/run/airctl/api.sock","privileged_services":["backup"]}`

// privileged_services lists valid service names, each once.
func TestConfigPrivilegedServices(t *testing.T) {
	c, err := ParseConfig([]byte(validConfig))
	if err != nil || len(c.PrivilegedServices) != 1 || c.PrivilegedServices[0] != "backup" {
		t.Fatalf("%+v %v", c.PrivilegedServices, err)
	}
	for name, list := range map[string][]string{"bad name": {"../x"}, "twice": {"backup", "backup"}} {
		c.PrivilegedServices = list
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The daemon refuses to start unless its configuration is root's alone.
func TestLoadConfigRootOnly(t *testing.T) {
	for name, tc := range map[string]struct {
		mode     uint32
		uid, gid int
		ok       bool
	}{
		"root read-write": {0o600, 0, 0, true},
		"root read-only":  {0o400, 0, 0, true},
		"world readable":  {0o644, 0, 0, false},
		"group readable":  {0o640, 0, 0, false},
		"other owner":     {0o600, 1000, 0, false},
		"other group":     {0o600, 0, 1000, false},
	} {
		fs := hostfake.NewFiles("/etc/airctl")
		if err := fs.WriteFile(ConfigPath, []byte(validConfig), tc.mode, tc.uid, tc.gid); err != nil {
			t.Fatal(err)
		}
		_, err := LoadConfig(fs, ConfigPath)
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}
