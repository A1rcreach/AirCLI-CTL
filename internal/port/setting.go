package port

// Setting is the stored value of a run-time setting (domain/setting names
// the keys, defaults and ranges; a key with no row has its default).
type Setting struct {
	Key       string
	Value     int64
	UpdatedBy string
	UpdatedAt int64
}

// SettingRepo stores the run-time settings. Owned by app/settings.
type SettingRepo interface {
	ListSettings() ([]Setting, error)
	// PutSetting creates or replaces a setting.
	PutSetting(s Setting) error
}
