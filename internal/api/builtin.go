package api

// BuiltinListResult is the overview of airctl's own services
// (service.builtin.list); each is managed by the module named in Manage.
type BuiltinListResult struct {
	Services []BuiltinService `json:"services"`
}

// BuiltinService is one built-in service's unit state.
type BuiltinService struct {
	Name        string `json:"name"`
	Unit        string `json:"unit"`
	LoadState   string `json:"load_state"`
	ActiveState string `json:"active_state"`
	SubState    string `json:"sub_state"`
	MainPID     uint32 `json:"main_pid"`
	Manage      string `json:"manage"`
}
