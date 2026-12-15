package machine

import "strings"

// BaseMarker opens every base unit airctl writes: a unit file is airctl's
// (and removable) only when it starts with it.
const BaseMarker = "# airctl base unit"

// BaseUnit is the minimal base unit of a unit without a fragment of its
// own: systemd does not load a unit that has drop-ins only (verified on
// the harness, systemd 257: LoadState=not-found), so the base gives it a
// fragment; every setting still lives in the drop-in (dropIn: its file
// name in <unit>.d/). [Install] is here because systemctl enable reads it
// from the fragment.
func BaseUnit(unit, dropIn string) []byte {
	return []byte(BaseMarker + "; settings live in " + unit + ".d/" + dropIn + ". Do not edit.\n" +
		"[Unit]\nDescription=airctl managed service " + unit + "\n\n[Install]\nWantedBy=multi-user.target\n")
}

// IsBaseUnit reports whether a unit file is an airctl base unit.
func IsBaseUnit(text []byte) bool { return strings.HasPrefix(string(text), BaseMarker) }
