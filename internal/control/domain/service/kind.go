package service

// Kind describes one top-level service category under the install root.
// Three independent dimensions (see layout-discovery product research):
// Prebuilt — install creates the directory; Creatable — users may create
// services of this kind; MonitorByDefault — new services start with
// behavior monitoring on. Kind is not a live inheritance layer.
type Kind struct {
	Name             string
	Prebuilt         bool
	Creatable        bool
	MonitorByDefault bool
}

// Catalog is the fixed set of kinds. Development builds do not migrate
// old names.
var Catalog = []Kind{
	{Name: "server", Prebuilt: true, Creatable: true, MonitorByDefault: true},
	{Name: "workspace", Prebuilt: true, Creatable: true, MonitorByDefault: true},
	{Name: "agents", Prebuilt: true, Creatable: true, MonitorByDefault: true},
	{Name: "container", Prebuilt: true, Creatable: true, MonitorByDefault: true},
	{Name: "system", Prebuilt: true, Creatable: false, MonitorByDefault: false},
}

// Kinds indexes Catalog by name for membership checks.
var Kinds = func() map[string]Kind {
	m := make(map[string]Kind, len(Catalog))
	for _, k := range Catalog {
		m[k.Name] = k
	}
	return m
}()

// KindNames lists catalog names in catalog order for stable install layout.
func KindNames() []string {
	out := make([]string, len(Catalog))
	for i, k := range Catalog {
		out[i] = k.Name
	}
	return out
}
