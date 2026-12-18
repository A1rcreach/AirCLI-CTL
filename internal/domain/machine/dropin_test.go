package machine

import (
	"strings"
	"testing"
)

// Good is a drop-in shaped like the control service renders it.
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
	run, err := CheckDropIn(Good, "/aircreach", false)
	if err != nil {
		t.Fatal(err)
	}
	if want := (Run{User: "demo", Group: "demo", Program: "/aircreach/demo/bin/run"}); run != want {
		t.Fatalf("run = %+v, want %+v", run, want)
	}
	if !run.Exception("ops", "ops") || run.Exception("demo", "demo") {
		t.Fatalf("exception misjudged for %+v", run)
	}
	launcher := strings.Replace(Good, `ExecStart="/aircreach/demo/bin/run"`, `ExecStart="/usr/local/bin/airctl" "__credexec"`, 1)
	if _, err := CheckDropIn(launcher, "/aircreach", false); err != nil {
		t.Fatalf("launcher: %v", err)
	}
	relaxed := strings.Replace(Good, "NoNewPrivileges=yes", "NoNewPrivileges=no", 1)
	run, err = CheckDropIn(relaxed, "/aircreach", false)
	if err != nil || !run.Relaxed || !run.Exception("demo", "demo") {
		t.Fatalf("relaxed: %+v %v", run, err)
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
		"pipe exec prefix":  {`ExecStart="/aircreach`, `ExecStart=|"/aircreach`},
		"airctl exec":       {`"/aircreach/demo/bin/run"`, `"/aircreach/.airctl/bin/airctl-1"`},
		"cred leak linkca":  {"Environment=\n", "LoadCredentialEncrypted=leak:/aircreach/.airctl/secrets/linkca/ca.key.cred\nEnvironment=\n"},
		"cred leak multi":   {"Environment=\n", "LoadCredentialEncrypted=leak:/aircreach/.airctl/secrets/creds/ctl/master-key.cred\nLoadCredentialEncrypted=ok:/aircreach/.airctl/secrets/services/ok/1.cred\nEnvironment=\n"},
		"rw path root":      {"ReadWritePaths=/aircreach/demo", "ReadWritePaths=/"},
		"rw path airctl":    {"ReadWritePaths=/aircreach/demo", "ReadWritePaths=/aircreach/.airctl/etc"},
		"env ld_preload":    {`Environment="HOME=/aircreach/demo"`, `Environment="LD_PRELOAD=/tmp/pwn.so"`},
	} {
		bad := strings.Replace(Good, c[0], c[1], 1)
		if bad == Good {
			t.Fatalf("%s: case did not change the drop-in", name)
		}
		if _, err := CheckDropIn(bad, "/aircreach", false); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A privileged service may name root for User= and Group=; nothing else
// of the floor changes for it, and an unprivileged one may not.
func TestCheckDropInPrivileged(t *testing.T) {
	root := strings.NewReplacer("User=demo", "User=root", "Group=demo", "Group=root").Replace(Good)
	run, err := CheckDropIn(root, "/aircreach", true)
	if err != nil || run.User != "root" || run.Group != "root" || !run.Exception("ops", "ops") {
		t.Fatalf("privileged root drop-in: %+v %v", run, err)
	}
	if _, err := CheckDropIn(root, "/aircreach", false); err == nil {
		t.Fatal("root accepted for an unprivileged service")
	}
	for name, bad := range map[string]string{
		"directive off the whitelist": root + "AmbientCapabilities=CAP_SYS_ADMIN\n",
		"hardening dropped":           strings.Replace(root, "ProtectSystem=strict\n", "", 1),
		"capabilities kept":           strings.Replace(root, "CapabilityBoundingSet=\n", "CapabilityBoundingSet=CAP_NET_ADMIN\n", 1),
		"uid 0":                       strings.Replace(root, "User=root", "User=0", 1),
		"no user":                     strings.Replace(root, "User=root\n", "", 1),
		"program outside":             strings.Replace(root, "/aircreach/demo/bin/run", "/tmp/run", 1),
	} {
		if _, err := CheckDropIn(bad, "/aircreach", true); err == nil {
			t.Errorf("%s: accepted for a privileged service", name)
		}
	}
}
