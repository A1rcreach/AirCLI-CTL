package install

import (
	"encoding/json"
	"fmt"
	"path"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Installed is the own-unit record of the last successful admin install:
// the resolved names and whether the control unit and gateway sockets
// were actually placed. config.json holds the desired names; this file
// holds what is on the machine.
type Installed struct {
	Units   UnitsConfig `json:"units"`
	Control bool        `json:"control"`
	Gateway bool        `json:"gateway"`
}

// DesiredInstalled is the record this install should write for cfg.
func DesiredInstalled(cfg Config) Installed {
	return Installed{
		Units:   cfg.Units,
		Control: cfg.Web != nil,
		Gateway: cfg.Web != nil && cfg.Web.GatewayListen != nil,
	}
}

// OwnUnits are the unit names this record actually placed, in start
// order: the host agent socket and service, the gateway sockets, then
// the control service.
func (i Installed) OwnUnits() []string {
	if i.Units.Agent == "" {
		return nil
	}
	out := []string{i.Units.AgentSocket, i.Units.Agent}
	if i.Gateway {
		out = append(out, i.Units.GatewayHTTP, i.Units.GatewayHTTPS)
	}
	if i.Control {
		out = append(out, i.Units.Control)
	}
	return out
}

// MasterKeyDropIn is the applied control unit's master-key drop-in
// ("" when the record placed no control unit).
func (i Installed) MasterKeyDropIn(unitDir string) string {
	if !i.Control || i.Units.Control == "" {
		return ""
	}
	return path.Join(unitDir, i.Units.Control+".d", "airctl-master-key.conf")
}

// GatewayDropIn is the applied control unit's gateway drop-in
// ("" when the record placed no gateway sockets).
func (i Installed) GatewayDropIn(unitDir string) string {
	if !i.Control || !i.Gateway || i.Units.Control == "" {
		return ""
	}
	return path.Join(unitDir, i.Units.Control+".d", "airctl-gateway.conf")
}

// CheckApplied refuses a start when a record exists and the desired
// units differ from it. Changing units takes admin install, not a
// daemon restart. No record keeps the configuration names.
func CheckApplied(cfg Config, inst Installed, present bool) error {
	if !present {
		return nil
	}
	if inst != DesiredInstalled(cfg) {
		return fmt.Errorf("units in config.json differ from installed.json; run admin install")
	}
	return nil
}

// ApplyInstalled overlays the applied unit names onto cfg when a record
// is present. CheckApplied must already have accepted the pair.
func ApplyInstalled(cfg Config, inst Installed, present bool) Config {
	if present {
		cfg.Units = inst.Units
	}
	return cfg
}

// LoadInstalled reads the applied record. A missing file is an empty
// record, not an error: the first install, or a host from before the
// record existed. The file must be root's alone, like config.json.
func LoadInstalled(fs spi.Files, file string) (Installed, bool, error) {
	fi, err := fs.Stat(file)
	if err != nil {
		if isNotExist(err) {
			return Installed{}, false, nil
		}
		return Installed{}, false, fmt.Errorf("installed: %w", err)
	}
	if fi.UID != 0 || fi.GID != 0 || fi.Mode&0o077 != 0 {
		return Installed{}, false, fmt.Errorf("installed %s (refusing to start): must be root:root and readable and writable by root only (owner %d:%d, mode %o)", file, fi.UID, fi.GID, fi.Mode)
	}
	b, _, err := fs.ReadFile(file, 64<<10)
	if err != nil {
		return Installed{}, false, fmt.Errorf("installed: %w", err)
	}
	in, err := ParseInstalled(b)
	if err != nil {
		return Installed{}, false, fmt.Errorf("installed %s (refusing to start): %w", file, err)
	}
	return in, true, nil
}

// ParseInstalled strictly decodes an applied record: one JSON object,
// no unknown or repeated fields, every required field set.
func ParseInstalled(b []byte) (Installed, error) {
	keys, err := jsonstrict.ObjectKeys(b)
	if err != nil {
		return Installed{}, err
	}
	for _, k := range []string{"units", "control", "gateway"} {
		if !keys[k] {
			return Installed{}, fmt.Errorf("missing required field(s): %s", k)
		}
	}
	var in Installed
	if err := jsonstrict.Decode(b, &in); err != nil {
		return Installed{}, err
	}
	return in, in.Validate()
}

// Validate checks the resolved names of an applied record.
func (i Installed) Validate() error {
	if err := validate.UnitName(i.Units.Control); err != nil {
		return fmt.Errorf("field %q: %w", "units.control", err)
	}
	if err := validate.UnitName(i.Units.Agent); err != nil {
		return fmt.Errorf("field %q: %w", "units.agent", err)
	}
	if err := validate.SocketUnitName(i.Units.AgentSocket); err != nil {
		return fmt.Errorf("field %q: %w", "units.agent_socket", err)
	}
	if err := validate.SocketUnitName(i.Units.GatewayHTTP); err != nil {
		return fmt.Errorf("field %q: %w", "units.gateway_http", err)
	}
	if err := validate.SocketUnitName(i.Units.GatewayHTTPS); err != nil {
		return fmt.Errorf("field %q: %w", "units.gateway_https", err)
	}
	seen := map[string]string{}
	for _, u := range []struct{ field, name string }{
		{"units.control", i.Units.Control},
		{"units.agent", i.Units.Agent},
		{"units.agent_socket", i.Units.AgentSocket},
		{"units.gateway_http", i.Units.GatewayHTTP},
		{"units.gateway_https", i.Units.GatewayHTTPS},
	} {
		if prev, ok := seen[u.name]; ok {
			return fmt.Errorf("field %q: %q is already used by %s", u.field, u.name, prev)
		}
		seen[u.name] = u.field
	}
	if i.Gateway && !i.Control {
		return fmt.Errorf("field %q: gateway sockets need the control unit", "gateway")
	}
	return nil
}

// SaveInstalled writes the applied record (root:root 0600).
func SaveInstalled(fs spi.Files, file string, in Installed) error {
	if err := in.Validate(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(in, "", "  ")
	if err != nil {
		return err
	}
	return fs.WriteFile(file, append(b, '\n'), 0o600, 0, 0)
}
