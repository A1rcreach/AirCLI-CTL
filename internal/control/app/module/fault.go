package module

import (
	"errors"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// APIError is the API error of err: a copy of an *api.Error, otherwise
// the code of its fault kind. The diagnostic stays in Error().
func APIError(err error) *api.Error {
	var e *api.Error
	if errors.As(err, &e) {
		if e.Text.Key == "" {
			return api.ErrorText(e.Code, api.DetailOf(e.Code), e.Error())
		}
		return e
	}
	code := map[fault.Kind]api.Code{fault.Invalid: api.CodeInvalid, fault.SafetyCheck: api.CodeSafetyCheck, fault.Denied: api.CodeDenied,
		fault.NotFound: api.CodeNotFound, fault.Conflict: api.CodeConflict, fault.Unsupported: api.CodeUnsupported,
		fault.ServiceFailed: api.CodeServiceFailed, fault.CommandFailed: api.CodeCommandFailed}[fault.KindOf(err)]
	if code == "" {
		code = api.CodeInternal
	}
	diag := ""
	if err != nil {
		diag = err.Error()
	}
	text := api.DetailOf(code)
	if code == api.CodeInternal {
		text = api.DetailOf(api.CodeInternal)
	} else if key, args, ok := fault.UserText(err); ok {
		text = api.Text{Key: key, Args: args}
	}
	return api.ErrorText(code, text, diag)
}

// Code is the API code of err.
func Code(err error) api.Code { return APIError(err).Code }
