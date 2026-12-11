package install

import (
	"fmt"
	"strings"
)

// Unit names installed by airctl.
const (
	SocketUnit  = "airctl.socket"
	ServiceUnit = "airctl.service"
)

// RenderSocket renders airctl.socket. Everyone may connect: identity comes
// from SO_PEERCRED and authorization happens in the daemon.
func RenderSocket(socket string) string {
	return "[Unit]\n" +
		"Description=airctl API socket\n\n" +
		"[Socket]\n" +
		"ListenStream=" + socket + "\n" +
		"Accept=no\n" +
		"SocketUser=root\n" +
		"SocketGroup=root\n" +
		"SocketMode=0666\n" +
		"DirectoryMode=0755\n" +
		"RemoveOnStop=yes\n\n" +
		"[Install]\n" +
		"WantedBy=sockets.target\n"
}

// RenderService renders airctl.service for the pinned binary.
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
