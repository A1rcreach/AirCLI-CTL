package hostcap

// TelemetrySentinel is the declared host capability kind for the native
// Sentinel host telemetry agent.
const TelemetrySentinel = "telemetry.sentinel"

// TelemetryDescriptors builds the host capability descriptors contributed by
// Sentinel host telemetry.
func TelemetryDescriptors() []Descriptor {
	return []Descriptor{
		{Kind: TelemetrySentinel, Domain: DomainTelemetry},
	}
}
