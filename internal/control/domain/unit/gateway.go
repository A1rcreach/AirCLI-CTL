package unit

// GatewayDropIn is the gateway's drop-in: the group it runs with (whose
// members, the CTL service among them, reach its management socket:
// 0660 in a 0750 runtime directory) and hardening. The program and the
// account are in the base unit the daemon renders from its own
// configuration; the daemon's floor (machine.CheckGatewayDropIn) refuses
// anything else and a group other than its gateway.group.
func GatewayDropIn(group string) string {
	return "# airctl drop-in of the gateway: its group and hardening (the daemon's base unit holds the program and the account).\n" +
		"[Service]\nGroup=" + group + "\nNoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\nPrivateDevices=yes\n" +
		"ProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectControlGroups=yes\nRestrictSUIDSGID=yes\n" +
		"LockPersonality=yes\nRestrictNamespaces=yes\n"
}
