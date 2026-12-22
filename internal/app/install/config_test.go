package install

import (
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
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
	if _, err := RenderService("/aircreach/.airctl/bin/airctl-1 ; rm", configFile, DefaultAgentSocket); err == nil {
		t.Fatal("unsafe binary path accepted")
	}
	s, err := RenderService("/aircreach/.airctl/bin/airctl-1.0.0", configFile, DefaultAgentSocket)
	if err != nil || s == "" {
		t.Fatal(err)
	}
	if !strings.Contains(s, "Requires="+DefaultAgentSocket+"\n") {
		t.Fatalf("agent service misses Requires=:\n%s", s)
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
	unix := `{"delegate_user":"airctl-ctl","channel":{"mode":"unix"}}`
	tcp := `{"delegate_user":"airctl-ctl","channel":{"mode":"tcp","listen":"0.0.0.0:7443","cert_file":"/aircreach/.airctl/secrets/channels/link.pem"}}`
	if c, err := ParseConfig([]byte(full + tcp + "}")); err != nil {
		t.Errorf("tcp link refused: %v", err)
	} else if c.Web.Channel.CertFile != "/aircreach/.airctl/secrets/channels/link.pem" {
		t.Errorf("cert_file %q", c.Web.Channel.CertFile)
	}
	for _, w := range []string{unix, tcp} {
		c, err := ParseConfig([]byte(full + w + "}"))
		if err != nil {
			t.Errorf("valid web section refused: %v", err)
		} else if c.Units.Control != DefaultControlUnit || c.ControlUnit() != DefaultControlUnit {
			t.Errorf("units.control %q, want %q", c.Units.Control, DefaultControlUnit)
		}
	}
	if DefaultControlUnit != "airctl.service" || DefaultAgentUnit != "airctld.service" || DefaultAgentSocket != "airctld.socket" {
		t.Errorf("unit names %s %s %s", DefaultControlUnit, DefaultAgentUnit, DefaultAgentSocket)
	}
	for name, w := range map[string]string{
		"tcp without cert": strings.Replace(tcp, `,"cert_file":"/aircreach/.airctl/secrets/channels/link.pem"`, "", 1),
		"trust is gone":    strings.Replace(tcp, `"cert_file"`, `"trust":"mutual_tls","cert_file"`, 1),
		"key file is gone": strings.Replace(tcp, `"cert_file"`, `"key_file":"/aircreach/.airctl/secrets/channels/link.key","cert_file"`, 1),
		"cert outside":     strings.Replace(tcp, `"/aircreach/.airctl/secrets/channels/link.pem"`, `"/tmp/link.pem"`, 1),
		"unix with cert":   strings.Replace(unix, `"mode":"unix"`, `"mode":"unix","cert_file":"/aircreach/.airctl/secrets/channels/link.pem"`, 1),
		"unix with listen": strings.Replace(unix, `"mode":"unix"`, `"mode":"unix","listen":"127.0.0.1:1"`, 1),
		"no link mode":     strings.Replace(unix, `"mode":"unix"`, "", 1),
		"delegate is root": strings.Replace(unix, "airctl-ctl", "root", 1),
		"delegate is ops":  strings.Replace(unix, "airctl-ctl", "ops", 1),
		"session ttl here": strings.Replace(unix, `"channel"`, `"session_ttl_seconds":3600,"channel"`, 1), // the control service's own setting
	} {
		if _, err := ParseConfig([]byte(full + w + "}")); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// web.gateway_listen names the two addresses the gateway socket units
// bind (host:port or :port each, any ports, two different ones).
func TestGatewayListen(t *testing.T) {
	full := strings.TrimSuffix(validConfig, "}") + `,"web":{"delegate_user":"airctl-ctl","channel":{"mode":"unix"},"gateway_listen":`
	ok := `{"http":"0.0.0.0:80","https":"0.0.0.0:443"}`
	c, err := ParseConfig([]byte(full + ok + "}}"))
	if err != nil || c.Web.GatewayListen.HTTP != "0.0.0.0:80" || c.Web.GatewayListen.HTTPS != "0.0.0.0:443" {
		t.Fatalf("valid gateway_listen: %+v %v", c.Web, err)
	}
	c, err = ParseConfig([]byte(full + `{"http":":8080","https":":320"}` + "}}"))
	if err != nil || c.Web.GatewayListen.HTTPS != ":320" {
		t.Fatalf("every address, other ports: %+v %v", c.Web, err)
	}
	for name, l := range map[string]string{
		"no https":     `{"http":"0.0.0.0:80"}`,
		"same address": `{"http":"0.0.0.0:80","https":"0.0.0.0:80"}`,
		"no port":      `{"http":"0.0.0.0","https":"0.0.0.0:443"}`,
		"port zero":    `{"http":"0.0.0.0:0","https":"0.0.0.0:443"}`,
		"newline": `{"http":"0.0.0.0:80
ExecStart=/bin/x","https":"0.0.0.0:443"}`,
		"unknown field": `{"http":"0.0.0.0:80","https":"0.0.0.0:443","admin":"/run/x"}`,
		"same port":     `{"http":":320","https":"0.0.0.0:320"}`,
		"bare port":     `{"http":"8080","https":":320"}`,
	} {
		if _, err := ParseConfig([]byte(full + l + "}}")); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// placement.root is one tmpfs directory /run/<dir>/<name>; the placed
// files belong to the control service's account, so the section needs web.
func TestPlacementSection(t *testing.T) {
	web := `,"web":{"delegate_user":"airctl-ctl","channel":{"mode":"unix"}}`
	full := strings.TrimSuffix(validConfig, "}") + web + `,"placement":`
	ok := `{"root":"/run/airctl-ctl/certs"}`
	c, err := ParseConfig([]byte(full + ok + "}"))
	if err != nil || c.Placement.Root != "/run/airctl-ctl/certs" {
		t.Fatalf("valid placement section: %+v %v", c.Placement, err)
	}
	for name, p := range map[string]string{
		"outside /run":   strings.Replace(ok, "/run/airctl-ctl/certs", "/etc/certs/x", 1),
		"too shallow":    strings.Replace(ok, "/run/airctl-ctl/certs", "/run/certs", 1),
		"too deep":       strings.Replace(ok, "/run/airctl-ctl/certs", "/run/a/b/certs", 1),
		"not normalized": strings.Replace(ok, "/run/airctl-ctl/certs", "/run/airctl-ctl/../certs", 1),
		"user (gone)":    strings.Replace(ok, "}", `,"user":"gw"}`, 1),
	} {
		if _, err := ParseConfig([]byte(full + p + "}")); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	noWeb := strings.TrimSuffix(validConfig, "}") + `,"placement":` + ok + "}"
	if _, err := ParseConfig([]byte(noWeb)); err == nil {
		t.Error("placement without web: accepted")
	}
}

const validConfig = `{"root":"/aircreach","ops_user":"ops","ops_group":"ops","unit_dir":"/etc/systemd/system",
"sshd_config_dir":"/etc/ssh/sshd_config.d","sshd":"/usr/sbin/sshd","ssh_unit":"ssh.service",
"apt_get":"/usr/bin/apt-get","socket":"/run/airctl/api.sock","privileged_services":["backup"]}`

// The runtimes section is optional: absent, Docker is reached at
// dockerd's default socket; a given socket must be an absolute path.
func TestRuntimesSection(t *testing.T) {
	c, err := ParseConfig([]byte(validConfig))
	if err != nil || c.Runtimes.Docker.Socket != "/var/run/docker.sock" {
		t.Fatalf("default docker socket: %+v %v", c.Runtimes, err)
	}
	with := func(v string) string { return strings.TrimSuffix(validConfig, "}") + `,"runtimes":` + v + "}" }
	c, err = ParseConfig([]byte(with(`{"docker":{"socket":"/run/docker.sock"}}`)))
	if err != nil || c.Runtimes.Docker.Socket != "/run/docker.sock" {
		t.Fatalf("configured docker socket: %+v %v", c.Runtimes, err)
	}
	for name, v := range map[string]string{"relative": `{"docker":{"socket":"docker.sock"}}`, "unknown runtime": `{"podman":{}}`} {
		if _, err := ParseConfig([]byte(with(v))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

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

// The host agent refuses to start unless its configuration is root's alone.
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
		fs := hostfake.NewFiles(layout.Layout{Root: layout.DefaultRoot}.Etc())
		if err := fs.WriteFile(configFile, []byte(validConfig), tc.mode, tc.uid, tc.gid); err != nil {
			t.Fatal(err)
		}
		_, err := LoadConfig(fs, configFile)
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// SetGatewayListen (admin install --gateway-http/--gateway-https) turns
// the gateway module on with both addresses, or changes one of them; it
// needs the web section and keeps the addresses to the rules.
func TestSetGatewayListen(t *testing.T) {
	c := DefaultConfig()
	if err := c.SetGatewayListen("", ""); err != nil || c.Web != nil {
		t.Fatalf("nothing given: %v", err)
	}
	if err := c.SetGatewayListen(":80", ":320"); err == nil {
		t.Fatal("no web section: accepted")
	}
	c.Web = &WebConfig{DelegateUser: "airctl-ctl", Channel: ChannelConfig{Mode: ChannelUnix}}
	if err := c.SetGatewayListen("", ":320"); err == nil {
		t.Fatal("turned on with one address")
	}
	web := c.Web
	if err := c.SetGatewayListen(":80", ":320"); err != nil || *c.Web.GatewayListen != (GatewayListen{HTTP: ":80", HTTPS: ":320"}) {
		t.Fatalf("on: %+v %v", c.Web.GatewayListen, err)
	}
	if web.GatewayListen != nil {
		t.Fatal("the previous web section was changed in place")
	}
	if err := c.SetGatewayListen("", ":8443"); err != nil || *c.Web.GatewayListen != (GatewayListen{HTTP: ":80", HTTPS: ":8443"}) {
		t.Fatalf("change https: %+v %v", c.Web.GatewayListen, err)
	}
	if err := c.SetGatewayListen("", ":80"); err == nil {
		t.Fatal("same address accepted")
	}
}

func wantDefaultUnits(t *testing.T, c Config) {
	t.Helper()
	want := UnitsConfig{Control: DefaultControlUnit, Agent: DefaultAgentUnit, AgentSocket: DefaultAgentSocket,
		GatewayHTTP: DefaultGatewayHTTPSocket, GatewayHTTPS: DefaultGatewayHTTPSSocket}
	if c.Units != want {
		t.Fatalf("units %+v, want %+v", c.Units, want)
	}
}

// units may be omitted; empty agent_socket is derived from the agent
// service noun; a declared agent_socket wins; web.control_unit is unknown.
func TestUnitsConfig(t *testing.T) {
	wantDefaultUnits(t, DefaultConfig())
	c, err := ParseConfig([]byte(validConfig))
	if err != nil {
		t.Fatal(err)
	}
	wantDefaultUnits(t, c)
	if c.ControlUnit() != "" {
		t.Fatalf("control unit without web: %q", c.ControlUnit())
	}
	got := c.ProtectedUnits()
	want := []string{DefaultAgentUnit, DefaultAgentSocket, DefaultGatewayHTTPSocket, DefaultGatewayHTTPSSocket}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("protected without web: %v", got)
	}

	with := func(units string) string { return strings.TrimSuffix(validConfig, "}") + `,"units":` + units + "}" }
	c, err = ParseConfig([]byte(with(`{"agent":"airctl-host.service"}`)))
	if err != nil || c.Units.Agent != "airctl-host.service" || c.Units.AgentSocket != "airctl-host.socket" {
		t.Fatalf("derived socket: %+v %v", c.Units, err)
	}
	c, err = ParseConfig([]byte(with(`{"agent":"airctl-host.service","agent_socket":"airctl-api.socket"}`)))
	if err != nil || c.Units.AgentSocket != "airctl-api.socket" {
		t.Fatalf("declared socket: %+v %v", c.Units, err)
	}
	c, err = ParseConfig([]byte(strings.TrimSuffix(validConfig, "}") + `,"web":{"delegate_user":"airctl-ctl","channel":{"mode":"unix"}},"units":{"control":"airctl-ctl.service"}}`))
	if err != nil || c.Units.Control != "airctl-ctl.service" || c.ControlUnit() != "airctl-ctl.service" {
		t.Fatalf("declared control: %+v %v", c.Units, err)
	}
	if got := c.ProtectedUnits(); got[len(got)-1] != "airctl-ctl.service" {
		t.Fatalf("protected with web: %v", got)
	}

	old := strings.TrimSuffix(validConfig, "}") + `,"web":{"delegate_user":"airctl-ctl","control_unit":"airctl.service","channel":{"mode":"unix"}}}`
	if _, err := ParseConfig([]byte(old)); err == nil {
		t.Fatal("web.control_unit accepted")
	}
	for name, units := range map[string]string{
		"control equals agent":  `{"control":"airctld.service"}`,
		"socket equals gateway": `{"agent_socket":"airctl-http.socket"}`,
		"gateway collision":     `{"gateway_http":"airctl-https.socket"}`,
		"agent equals gateway":  `{"agent":"airctl-http.service","gateway_http":"airctl-http.socket","agent_socket":"airctl-http.socket"}`,
		"agent equals ssh":      `{"agent":"ssh.service"}`,
		"control equals docker": `{"control":"docker.service"}`,
		"socket equals docker":  `{"agent_socket":"docker.socket"}`,
	} {
		if _, err := ParseConfig([]byte(with(units))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
