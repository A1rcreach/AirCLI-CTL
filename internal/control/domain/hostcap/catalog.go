package hostcap

var defaultCatalog = MustCatalog(defaultDescriptors()...)

func defaultDescriptors() []Descriptor {
	rt := RuntimeDescriptors()
	tel := TelemetryDescriptors()
	out := make([]Descriptor, 0, len(rt)+len(tel))
	out = append(out, rt...)
	out = append(out, tel...)
	return out
}

// DefaultCatalog returns the control plane's default immutable host capability
// catalog, assembled from all declared domain contributors (runtime engines
// and Sentinel telemetry).
func DefaultCatalog() Catalog {
	return defaultCatalog
}
