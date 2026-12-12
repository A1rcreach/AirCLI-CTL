package api

// OpSystemSettings shows the System section: the daemon's and the CTL
// service's settings as the daemon runs them, and the link keys.
const OpSystemSettings Op = "system.settings"

// Link names the TCP links whose keys system.link.status and
// system.link.rotate manage: the CTL service's (web.link) and the remote
// CLI's (remote_cli).
const (
	LinkCTL    = "ctl"
	LinkRemote = "remote"
)

// LinkParams names a link (LinkCTL or LinkRemote).
type LinkParams struct {
	Link string `json:"link"`
}

// SystemSettingsResult is the System section. It carries no key
// material: key files are named only by their versions.
type SystemSettingsResult struct {
	Daemon DaemonSettings `json:"daemon"`
	CTL    CTLSettings    `json:"ctl"`
	Links  []LinkSummary  `json:"links"`
}

// DaemonSettings are the daemon's own settings.
type DaemonSettings struct {
	Root                     string `json:"root"`
	Socket                   string `json:"socket"`
	UnitDir                  string `json:"unit_dir"`
	ReconcileIntervalSeconds int    `json:"reconcile_interval_seconds"`
	RemoteCLIListen          string `json:"remote_cli_listen"`
	RemoteCLISessionTTL      int    `json:"remote_cli_session_ttl_seconds"`
}

// CTLSettings are the CTL service's settings (Configured false: no web
// section).
type CTLSettings struct {
	Configured        bool   `json:"configured"`
	Unit              string `json:"unit"`
	DelegateUser      string `json:"delegate_user"`
	SessionTTLSeconds int    `json:"session_ttl_seconds"`
	ReadOnly          bool   `json:"read_only"`
	LinkMode          string `json:"link_mode"`
	LinkListen        string `json:"link_listen"`
	OIDCIssuer        string `json:"oidc_issuer"`
}

// LinkSummary is one configured link's key versions.
type LinkSummary struct {
	Link     string `json:"link"`
	Current  int    `json:"current"`
	Previous int    `json:"previous"`
}
