package module

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// BackendRef is a registration's runtime reference as its backend takes
// it.
func BackendRef(r machine.Ref) spi.Ref {
	out := spi.Ref{Kind: spi.RuntimeKind(r.Kind)}
	if r.Systemd != nil {
		out.Systemd = &spi.SystemdRef{Unit: r.Systemd.Unit}
	}
	return out
}

// WireRef is a registration's runtime reference on the wire.
func WireRef(r machine.Ref) api.RuntimeRef {
	out := api.RuntimeRef{Kind: r.Kind}
	if r.Systemd != nil {
		out.Systemd = &api.SystemdRef{Unit: r.Systemd.Unit}
	}
	return out
}

// DomainRef is a wire runtime reference as a registration keeps it.
func DomainRef(r api.RuntimeRef) machine.Ref {
	out := machine.Ref{Kind: r.Kind}
	if r.Systemd != nil {
		out.Systemd = &machine.SystemdRef{Unit: r.Systemd.Unit}
	}
	return out
}
