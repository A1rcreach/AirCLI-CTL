package install

import (
	"fmt"
	"strings"
)

// Unit names installed by airctl.
const (
	SocketUnit  = "airctld.socket"
	ServiceUnit = "airctld.service"
)

// RenderSocket renders airctld.socket: api.sock is 0660 root:group, group
// being the CTL service's primary group, so only root (machine-side
// requests) and the CTL service (everyone else's requests, authorized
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
