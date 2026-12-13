package module

import (
	"errors"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// APIError is the API error of err: an *api.Error as is, otherwise the
// code of its fault kind.
func APIError(err error) *api.Error {
	var e *api.Error
	if errors.As(err, &e) {
		return e
	}
	code := map[fault.Kind]api.Code{fault.Invalid: api.CodeInvalid, fault.Unsafe: api.CodeUnsafe, fault.Denied: api.CodeDenied,
		fault.NotFound: api.CodeNotFound, fault.Conflict: api.CodeConflict, fault.Unsupported: api.CodeUnsupported, fault.NotInstalled: api.CodeNotInstalled,
		fault.Unit: api.CodeUnit, fault.Exec: api.CodeExec}[fault.KindOf(err)]
	if code == "" {
		code = api.CodeInternal
	}
	return &api.Error{Code: code, Message: err.Error()}
}

// Code is the API code of err.
func Code(err error) api.Code { return APIError(err).Code }
