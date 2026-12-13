package unit

// GatewayDropIn is the gateway's drop-in: hardening only. The program and
// the account are in the base unit the daemon renders from its own
// configuration; the daemon's floor (machine.CheckGatewayDropIn) refuses
// anything else.
func GatewayDropIn() string {
	return "# airctl drop-in of the gateway: hardening only (the daemon's base unit holds the program and the account).\n" +
		"[Service]\nNoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\nPrivateDevices=yes\n" +
		"ProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectControlGroups=yes\nRestrictSUIDSGID=yes\n" +
		"LockPersonality=yes\nRestrictNamespaces=yes\n"
}
