package api

// The System section's settings (app/settings).
const (
	// OpSystemSettingsShow shows the daemon's and the CTL service's
	// configured settings as the daemon runs them, the links' certificate generations and the
	// settings an administrator can change at run time.
	OpSystemSettingsShow Op = "system.settings.show"
	// OpSystemSettingsSet changes one run-time setting; it takes effect at
	// once, without a restart.
	OpSystemSettingsSet Op = "system.settings.set"
	// OpSystemDaemonSettings is the daemon's own part of the System
	// section (its configured settings and link generations), read only; only
	// the CTL service's link and local root may ask (settings.show merges
	// it with the CTL service's part).
	OpSystemDaemonSettings Op = "system.daemon.settings"
)

// DaemonSettingsResult is the daemon's part of the System section.
type DaemonSettingsResult struct {
	Daemon DaemonSettings `json:"daemon"`
	Links  []LinkSummary  `json:"links"`
}

// SettingSetParams changes the run-time setting Key to Value.
type SettingSetParams struct {
	Key   string `json:"key"`
	Value int64  `json:"value"`
}

// SettingInfo is a run-time setting with its default and allowed range;
// UpdatedBy and UpdatedAt are empty while it still has its default.
type SettingInfo struct {
	Key       string `json:"key"`
	Current   int64  `json:"current"`
	Default   int64  `json:"default"`
	Min       int64  `json:"min"`
	Max       int64  `json:"max"`
	Note      string `json:"note"`
	UpdatedBy string `json:"updated_by,omitempty"`
	UpdatedAt int64  `json:"updated_at,omitempty"`
}

// Link names the TCP links the daemon's link CA keeps a certificate for:
// the CTL service's (web.link) and the remote CLI entry's (remote_cli).
const (
	LinkCTL    = "ctl"
	LinkRemote = "remote"
)

// SystemSettingsResult is the System section. It carries no key
// material: a link's certificate is named only by its generation.
type SystemSettingsResult struct {
	Daemon DaemonSettings `json:"daemon"`
	CTL    CTLSettings    `json:"ctl"`
	Links  []LinkSummary  `json:"links"`
	// Editable are the settings that can be changed at run time.
	Editable []SettingInfo `json:"editable"`
}

// DaemonSettings are the daemon's own settings.
type DaemonSettings struct {
	Root    string `json:"root"`
	Socket  string `json:"socket"`
	UnitDir string `json:"unit_dir"`
	// CTLUnit and CTLUser are the daemon's view of the CTL service
	// (web.ctl_unit, web.delegate_user; "" without a web section).
	CTLUnit string `json:"ctl_unit"`
	CTLUser string `json:"ctl_user"`
}

// CTLSettings are the CTL service's settings (Configured false: no web
// section).
type CTLSettings struct {
	Configured        bool   `json:"configured"`
	SessionTTLSeconds int    `json:"session_ttl_seconds"`
	ReadOnly          bool   `json:"read_only"`
	LinkMode          string `json:"link_mode"`
	LinkListen        string `json:"link_listen"`
	OIDCIssuer        string `json:"oidc_issuer"`
	// RemoteCLIListen is the remote CLI entry's loopback listener ("":
	// none), RemoteCLISessionTTL the lifetime of its sessions.
	RemoteCLIListen     string `json:"remote_cli_listen"`
	RemoteCLISessionTTL int    `json:"remote_cli_session_ttl_seconds"`
}

// LinkSummary is one configured link's current certificate generation.
type LinkSummary struct {
	Link    string `json:"link"`
	Current int    `json:"current"`
}
