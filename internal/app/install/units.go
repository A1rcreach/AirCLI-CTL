package install

import (
	"fmt"
	"strings"
)

// Unit names installed by airctl.
const (
	SocketUnit  = "airctld.socket"
	ServiceUnit = "airctld.service"
	// GatewayHTTPSocket and GatewayHTTPSSocket bind web.gateway_listen
	// for the control service, which hands them to its gateway child.
	GatewayHTTPSocket  = "airctl-http.socket"
	GatewayHTTPSSocket = "airctl-https.socket"
)

// RenderSocket renders airctld.socket: api.sock is 0660 root:group, group
// being the control service's primary group, so only root (machine-side
// requests) and the control service (everyone else's requests, authorized
// by the control plane and forwarded) may connect; other users get
// EACCES and go through ctl.sock.
func RenderSocket(socket, group string) string {
	return "[Unit]\n" +
		"Description=airctl API socket\n\n" +
		"[Socket]\n" +
		"ListenStream=" + socket + "\n" +
		"Accept=no\n" +
		"SocketUser=root\n" +
		"SocketGroup=" + group + "\n" +
		"SocketMode=0660\n" +
		"DirectoryMode=0755\n" +
		"RemoveOnStop=yes\n\n" +
		"[Install]\n" +
		"WantedBy=sockets.target\n"
}

// RenderService renders airctld.service for the pinned binary.
func RenderService(binary, config string) (string, error) {
	for _, p := range []string{binary, config} {
		if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, " \t\n\"'\\%$;") {
			return "", fmt.Errorf("unsafe path for unit: %q", p)
		}
	}
	return "[Unit]\n" +
		"Description=airctl daemon (airctld)\n" +
		"Requires=" + SocketUnit + "\n" +
		"After=" + SocketUnit + " dbus.service\n" +
		"StartLimitIntervalSec=60\n" +
		"StartLimitBurst=10\n\n" +
		"[Service]\n" +
		"Type=notify\n" +
		"NotifyAccess=main\n" +
		"ExecStart=" + binary + " daemon --config " + config + "\n" +
		"Restart=on-failure\n" +
		"RestartSec=2s\n" +
		"WatchdogSec=30s\n" +
		"UMask=0077\n" +
		"LimitCORE=0\n" +
		"NoNewPrivileges=yes\n" +
		"PrivateTmp=yes\n" +
		"ProtectKernelModules=yes\n" +
		"ProtectKernelTunables=yes\n" +
		"ProtectControlGroups=yes\n" +
		"ProtectClock=yes\n" +
		"LockPersonality=yes\n" +
		"RestrictRealtime=yes\n" +
		"SystemCallArchitectures=native\n\n" +
		"[Install]\n" +
		"WantedBy=multi-user.target\n", nil
}

// RenderGatewaySocket renders a gateway socket unit: systemd binds addr
// (":320", every address, becomes ListenStream=320: IPv6 and IPv4) and
// passes it to the CTL unit under name (FileDescriptorName=, read through
// primitive/activation); the unit never accepts itself.
func RenderGatewaySocket(name, addr, ctlUnit string) string {
	return "[Unit]\n" +
		"Description=airctl gateway " + name + " socket\n\n" +
		"[Socket]\n" +
		"ListenStream=" + strings.TrimPrefix(addr, ":") + "\n" +
		"Accept=no\n" +
		"FileDescriptorName=" + name + "\n" +
		"Service=" + ctlUnit + "\n\n" +
		"[Install]\n" +
		"WantedBy=sockets.target\n"
}

// RenderGatewayDropIn renders the CTL unit's gateway drop-in: the unit
// pulls in both sockets and receives them (Sockets=); Wants=, not
// Requires=: stopping a socket unit (admin uninstall or rollback) must
// not stop the control service, which keeps the listeners it holds; KillMode=
// control-group ends the gateway child with the control service however it
// stops (with the child's own parent-death signal).
func RenderGatewayDropIn() string {
	both := GatewayHTTPSocket + " " + GatewayHTTPSSocket
	return "# airctl: the gateway is this service's child. Do not edit.\n" +
		"[Unit]\n" +
		"Wants=" + both + "\n" +
		"After=" + both + "\n\n" +
		"[Service]\n" +
		"Sockets=" + both + "\n" +
		"KillMode=control-group\n"
}

// ControlRuntimeDir is the control service's runtime directory under /run
// (RuntimeDirectory=, tmpfs): its local socket (apiclient.CTLSocket), the
// gateway generations and the certificates placed for the gateway live
// there; systemd removes it when the service stops, so placed plaintext
// never outlives the service.
const ControlRuntimeDir = "airctl-ctl"

// RenderControlService renders the control service unit. binary is the
// versioned airctl file; database is the layout-derived ctl.db path;
// ReadWritePaths covers its data directory only (it reads its
// configuration and its link bundle in .airctl/secrets/channels); everything else it
// writes is in its runtime directory (ControlRuntimeDir). Type=notify: the
// service reports READY=1 once it serves, so a start job waits for that.
// It depends on the host agent's socket, not its service: api.sock starts
// the host agent on demand, and a host agent restart (an upgrade, a crash,
// a failed self-check) neither stops nor restarts the control service.
func RenderControlService(binary, config, database, user, group, dataDir string) (string, error) {
	for _, p := range []string{binary, config, database, dataDir} {
		if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, " \t\n\"'\\%$;") {
			return "", fmt.Errorf("unsafe path for unit: %q", p)
		}
	}
	if user == "" || group == "" {
		return "", fmt.Errorf("control service user and group required")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[Unit]\n")
	fmt.Fprintf(&b, "Description=AirCreach control plane\n")
	fmt.Fprintf(&b, "After=network.target %s\n", SocketUnit)
	fmt.Fprintf(&b, "Requires=%s\n\n", SocketUnit)
	fmt.Fprintf(&b, "[Service]\n")
	fmt.Fprintf(&b, "Type=notify\n")
	fmt.Fprintf(&b, "User=%s\n", user)
	fmt.Fprintf(&b, "Group=%s\n", group)
	fmt.Fprintf(&b, "ExecStart=%s ctl-service --config %s --database %s\n", binary, config, database)
	fmt.Fprintf(&b, "ReadWritePaths=%s\n", dataDir)
	fmt.Fprintf(&b, "RuntimeDirectory=%s\n", ControlRuntimeDir)
	fmt.Fprintf(&b, "RuntimeDirectoryMode=0755\n")
	fmt.Fprintf(&b, "Restart=on-failure\n")
	fmt.Fprintf(&b, "RestartSec=2s\n")
	fmt.Fprintf(&b, "UMask=0077\n")
	fmt.Fprintf(&b, "LimitCORE=0\n")
	fmt.Fprintf(&b, "NoNewPrivileges=yes\n")
	fmt.Fprintf(&b, "PrivateTmp=yes\n")
	fmt.Fprintf(&b, "ProtectSystem=strict\n")
	fmt.Fprintf(&b, "ProtectHome=yes\n")
	fmt.Fprintf(&b, "ProtectKernelModules=yes\n")
	fmt.Fprintf(&b, "ProtectKernelTunables=yes\n")
	fmt.Fprintf(&b, "ProtectControlGroups=yes\n")
	fmt.Fprintf(&b, "ProtectClock=yes\n")
	fmt.Fprintf(&b, "LockPersonality=yes\n")
	fmt.Fprintf(&b, "RestrictRealtime=yes\n")
	fmt.Fprintf(&b, "SystemCallArchitectures=native\n\n")
	fmt.Fprintf(&b, "[Install]\n")
	fmt.Fprintf(&b, "WantedBy=multi-user.target\n")
	return b.String(), nil
}
