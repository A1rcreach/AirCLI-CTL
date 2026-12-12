package machine

import (
	"strings"
	"testing"
)

// Good is a drop-in shaped like the CTL service renders it.
const Good = `# airctl
[Unit]
Description=demo
After=network.target

[Service]
Type=simple
User=demo
Group=demo
SupplementaryGroups=
Environment=
Environment="HOME=/aircreach/demo"
WorkingDirectory=/aircreach/demo
ExecStart=
ExecStart="/aircreach/demo/bin/run" "--port" "8080"
Restart=on-failure
RestartSec=3s
UMask=0007
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=
ReadWritePaths=/aircreach/demo
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictNamespaces=yes
CapabilityBoundingSet=
`

func TestCheckDropInAcceptsRendered(t *testing.T) {
	if err := CheckDropIn(Good, "/aircreach"); err != nil {
		t.Fatal(err)
	}
	launcher := strings.Replace(Good, `ExecStart="/aircreach/demo/bin/run"`, `ExecStart="/usr/local/bin/airctl" "__credexec"`, 1)
	if err := CheckDropIn(launcher, "/aircreach"); err != nil {
		t.Fatalf("launcher: %v", err)
	}
	relaxed := strings.Replace(Good, "NoNewPrivileges=yes", "NoNewPrivileges=no", 1)
	if err := CheckDropIn(relaxed, "/aircreach"); err != nil {
		t.Fatalf("relaxed: %v", err)
	}
}

// Each change breaks one rule of the floor.
func TestCheckDropInFloor(t *testing.T) {
	for name, c := range map[string][2]string{
		"root user":         {"User=demo", "User=root"},
		"uid 0":             {"User=demo", "User=0"},
		"no user":           {"User=demo\n", ""},
		"root group":        {"Group=demo", "Group=root"},
		"unknown key":       {"UMask=0007", "UMask=0007\nAmbientCapabilities=CAP_SYS_ADMIN"},
		"unknown section":   {"[Unit]", "[Install]"},
		"weakened":          {"ProtectSystem=strict", "ProtectSystem=full"},
		"missing hardening": {"PrivateDevices=yes\n", ""},
		"capabilities":      {"CapabilityBoundingSet=", "CapabilityBoundingSet=CAP_NET_ADMIN"},
		"groups":            {"SupplementaryGroups=", "SupplementaryGroups=sudo"},
		"outside program":   {"/aircreach/demo/bin/run", "/tmp/run"},
		"escaping program":  {"/aircreach/demo/bin/run", "/aircreach/../tmp/run"},
		"privileged prefix": {`ExecStart="/aircreach`, `ExecStart=+"/aircreach`},
		"two execs":         {"ExecStart=\n", "ExecStart=/usr/bin/true\n"},
		"continuation":      {"Restart=on-failure", "Restart=on-failure \\"},
		"no nnp":            {"NoNewPrivileges=yes\n", ""},
	} {
		bad := strings.Replace(Good, c[0], c[1], 1)
		if bad == Good {
			t.Fatalf("%s: case did not change the drop-in", name)
		}
		if err := CheckDropIn(bad, "/aircreach"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
