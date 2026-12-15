package port

// SystemSetting is the stored value of a system item (domain/setting
// declares the items; an item with no row has its default).
type SystemSetting struct {
	Key       string
	Value     string // canonical JSON
	UpdatedBy string
	UpdatedAt int64
}

// UserSetting is an account's stored value of a user item.
type UserSetting struct {
	Key       string
	Value     string // canonical JSON
	UpdatedAt int64
}

// SettingPolicy is an administrator's constraint on a user item: a locked
// value, a floor, or both.
type SettingPolicy struct {
	Key       string
	Lock      *string // canonical JSON
	Floor     *int64
	UpdatedBy string
	UpdatedAt int64
}

// SettingRepo stores the item values and policies. Owned by app/setting.
type SettingRepo interface {
	ListSystemSettings() ([]SystemSetting, error)
	// PutSystemSetting creates or replaces a system value.
	PutSystemSetting(s SystemSetting) error
	// UserSettings are an account's values and its settings revision.
	UserSettings(account string) ([]UserSetting, int64, error)
	// PutUserSetting creates or replaces one of an account's values.
	PutUserSetting(account string, s UserSetting) error
	// DeleteUserSettings deletes an account's values of keys (all of them
	// when keys is empty).
	DeleteUserSettings(account string, keys []string) error
	// BumpSettingsRevision counts one change of an account's values and
	// returns the new revision (fault.NotFound: no such account).
	BumpSettingsRevision(account string) (int64, error)
	ListSettingPolicies() ([]SettingPolicy, error)
	// PutSettingPolicy creates or replaces a policy.
	PutSettingPolicy(p SettingPolicy) error
	// DeleteSettingPolicy deletes a policy (false: there was none).
	DeleteSettingPolicy(key string) (bool, error)
}
