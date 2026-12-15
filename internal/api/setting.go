package api

import "encoding/json"

// The configuration items (control/app/setting): the catalog the modules
// declare, the caller's own user values, the system values and the
// administrators' policies on user items.
const (
	// OpSettingCatalog is the catalog of items with their texts; a caller
	// holding the current digest gets unchanged and no items.
	OpSettingCatalog Op = "setting.catalog"
	// OpSettingShow is the caller's values, the policies, the effective
	// user values and the public system values.
	OpSettingShow Op = "setting.show"
	// OpSettingSet sets one of the caller's user values.
	OpSettingSet Op = "setting.set"
	// OpSettingReset drops the caller's user values of keys (all when none).
	OpSettingReset Op = "setting.reset"
	// OpSettingSystemShow is every system item's value (admin).
	OpSettingSystemShow Op = "setting.system.show"
	// OpSettingSystemSet sets a system value; it is in force at once.
	OpSettingSystemSet Op = "setting.system.set"
	// OpSettingPolicySet locks a user item or sets its floor.
	OpSettingPolicySet Op = "setting.policy.set"
	// OpSettingPolicyClear drops a user item's policy.
	OpSettingPolicyClear Op = "setting.policy.clear"
)

// The System section's configured part.
const (
	// OpSystemConfigShow shows the daemon's and the CTL service's
	// configured settings (configuration files, in force until a restart)
	// and the links' certificate generations.
	OpSystemConfigShow Op = "system.config.show"
	// OpSystemDaemonSettings is the daemon's own part of the System
	// section (its configured settings and link generations), read only;
	// only the CTL service's link and local root may ask
	// (system.config.show merges it with the CTL service's part).
	OpSystemDaemonSettings Op = "system.daemon.settings"
)

// SettingCatalogParams carries the digest of the catalog the caller holds
// ("" for none).
type SettingCatalogParams struct {
	Digest string `json:"digest,omitempty"`
}

// SettingCatalogResult is the catalog: Items and Categories are left out
// when Unchanged (the caller's digest is the current one).
type SettingCatalogResult struct {
	Digest     string                    `json:"digest"`
	Unchanged  bool                      `json:"unchanged"`
	Items      []SettingItem             `json:"items,omitempty"`
	Categories map[string]LocalizedNames `json:"categories,omitempty"`
}

// LocalizedNames is a text by locale ("zh-CN", "en").
type LocalizedNames map[string]string

// SettingItem describes one item. Default is JSON; Min, Max and Step are
// set for an int, Values for an enum (the choices) or a list (the
// elements), Pattern for a list of free elements (the regular expression
// each element matches as a whole), MaxItems for a list.
type SettingItem struct {
	Key      string          `json:"key"`
	Scope    string          `json:"scope"` // user | system
	Kind     string          `json:"kind"`  // int | bool | enum | list
	Default  json.RawMessage `json:"default"`
	Min      *int64          `json:"min,omitempty"`
	Max      *int64          `json:"max,omitempty"`
	Step     *int64          `json:"step,omitempty"`
	Values   []string        `json:"values,omitempty"`
	Pattern  string          `json:"pattern,omitempty"`
	MaxItems int             `json:"max_items,omitempty"`
	Category string          `json:"category"`
	Order    int             `json:"order"`
	Security bool            `json:"security"`
	Lockable bool            `json:"lockable"`
	Floor    bool            `json:"floor"`
	Public   bool            `json:"public"`
	// Text is the item's texts by locale.
	Text map[string]SettingText `json:"text"`
}

// SettingText is an item's title, help and value names in one locale.
type SettingText struct {
	Title  string            `json:"title"`
	Help   string            `json:"help"`
	Values map[string]string `json:"values,omitempty"`
}

// SettingShowResult is what the caller's interface runs on: its own user
// values (Values, only the ones it set), the policies on user items, the
// effective value of every user item and of every public system item.
// Revision counts the changes of the caller's values.
type SettingShowResult struct {
	Account         string                     `json:"account"`
	CatalogDigest   string                     `json:"catalog_digest"`
	Revision        int64                      `json:"revision"`
	Values          map[string]json.RawMessage `json:"values"`
	Policies        map[string]SettingPolicy   `json:"policies"`
	Effective       map[string]json.RawMessage `json:"effective"`
	SystemEffective map[string]json.RawMessage `json:"system_effective"`
}

// SettingPolicy is an administrator's constraint on a user item: Lock is
// the locked value (JSON), Floor the lowest value in force.
type SettingPolicy struct {
	Lock      json.RawMessage `json:"lock,omitempty"`
	Floor     *int64          `json:"floor,omitempty"`
	UpdatedBy string          `json:"updated_by"`
	UpdatedAt int64           `json:"updated_at"`
}

// SettingSetParams sets item Key to Value (JSON).
type SettingSetParams struct {
	Key   string          `json:"key"`
	Value json.RawMessage `json:"value"`
}

// SettingResetParams drops the caller's values of Keys (all when empty).
type SettingResetParams struct {
	Keys []string `json:"keys"`
}

// SettingWriteResult answers setting.set and setting.reset: the caller's
// new revision and the effective value of every user item.
type SettingWriteResult struct {
	Revision  int64                      `json:"revision"`
	Effective map[string]json.RawMessage `json:"effective"`
}

// SettingSystemShowResult is every system item's value.
type SettingSystemShowResult struct {
	Items []SystemSettingValue `json:"items"`
}

// SystemSettingValue is a system item's current value (JSON) and default;
// UpdatedBy and UpdatedAt are empty while it has its default.
type SystemSettingValue struct {
	Key       string          `json:"key"`
	Current   json.RawMessage `json:"current"`
	Default   json.RawMessage `json:"default"`
	UpdatedBy string          `json:"updated_by,omitempty"`
	UpdatedAt int64           `json:"updated_at,omitempty"`
}

// SettingPolicySetParams locks user item Key to Lock (JSON) or sets its
// Floor, or both; the item must allow it.
type SettingPolicySetParams struct {
	Key   string          `json:"key"`
	Lock  json.RawMessage `json:"lock,omitempty"`
	Floor *int64          `json:"floor,omitempty"`
}

// SettingPolicyResult is a user item's policy after setting.policy.set.
type SettingPolicyResult struct {
	Key string `json:"key"`
	SettingPolicy
}

// SettingKeyParams names an item.
type SettingKeyParams struct {
	Key string `json:"key"`
}

// DaemonSettingsResult is the daemon's part of the System section.
type DaemonSettingsResult struct {
	Daemon DaemonSettings `json:"daemon"`
	Links  []LinkSummary  `json:"links"`
}

// SystemConfigResult is the System section's configured part. It carries
// no key material: a link's certificate is named only by its generation.
type SystemConfigResult struct {
	Daemon DaemonSettings `json:"daemon"`
	CTL    CTLSettings    `json:"ctl"`
	Links  []LinkSummary  `json:"links"`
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
