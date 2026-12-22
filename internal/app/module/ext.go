package module

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// ExtParams decodes an extension's params into its descriptor's type,
// refusing unknown fields (the backend reads them again as its own).
func ExtParams(d api.ExtDescriptor, raw json.RawMessage) error {
	if len(raw) == 0 {
		raw = json.RawMessage("{}")
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(d.New()); err != nil {
		return fault.User(fault.Invalid, "err.detail.host.params", map[string]string{"name": fmt.Sprint(d.Op())}, "%s params: %v", d.Op(), err)
	}
	return nil
}
