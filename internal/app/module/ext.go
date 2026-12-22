package module

import (
	"encoding/json"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
)

// ExtParams decodes an extension's params into its descriptor's type,
// refusing unknown fields (the backend reads them again as its own).
func ExtParams(d api.ExtDescriptor, raw json.RawMessage) error {
	if len(raw) == 0 {
		raw = json.RawMessage("{}")
	}
	if err := jsonstrict.Decode(raw, d.New()); err != nil {
		return fault.User(fault.Invalid, "err.detail.host.params", map[string]string{"name": fmt.Sprint(d.Op())}, "%s params: %v", d.Op(), err)
	}
	return nil
}
