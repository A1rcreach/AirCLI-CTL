package hostcap

import "github.com/A1rcreach/AirCLI-CTL/internal/runtimes"

// RuntimeDescriptors builds the host capability descriptors contributed by
// the runtime table (internal/runtimes).
func RuntimeDescriptors() []Descriptor {
	out := make([]Descriptor, 0, len(runtimes.All))
	for _, d := range runtimes.All {
		if d.HostCapability {
			out = append(out, Descriptor{Kind: d.Kind, Domain: DomainRuntime})
		}
	}
	return out
}
