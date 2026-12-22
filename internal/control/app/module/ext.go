package module

import (
	"encoding/json"
	"fmt"
	"reflect"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// ExtResult decodes an extension read's answer (state.ext) into the
// descriptor's result type.
func ExtResult(d api.ExtDescriptor, a api.ExtAnswer) (any, error) {
	v := reflect.New(d.Result)
	if err := json.Unmarshal(a.Result, v.Interface()); err != nil {
		return nil, fault.User(fault.ServiceFailed, "err.detail.service.unreadable_answer", map[string]string{"name": fmt.Sprint(d.Op())}, "%s: unreadable answer: %v", d.Op(), err)
	}
	return v.Elem().Interface(), nil
}
