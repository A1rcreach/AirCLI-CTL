package module

import (
	"context"
	"reflect"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

var emptyParamsType = reflect.TypeFor[*api.Empty]()

// TypedCall is an authorized Call whose Params has been validated as *P.
type TypedCall[P any] struct {
	*Call
	Params *P
}

// DecodeTypedParams validates that params is a non-nil *P.
// An untyped nil or a typed-nil *api.Empty is normalized to &api.Empty{} for
// *api.Empty targets (e.g. direct unit-test calls); any other mismatch,
// including a typed-nil *P, is rejected so callers never dereference nil.
func DecodeTypedParams[P any](params any) (*P, bool) {
	want := reflect.TypeFor[*P]()
	p, ok := params.(*P)
	if ok && p != nil {
		return p, true
	}
	// p is nil here: either an untyped nil (ok == false) or a typed-nil *P.
	if want == emptyParamsType && (ok || params == nil) {
		var zero P
		return &zero, true
	}
	return nil, false
}

// TypedHandler wraps a strongly-typed operation handler as a module.Handler.
// A mismatched Params type, or a typed-nil *P other than *api.Empty, returns
// fault.Internal instead of panicking.
// For *api.Empty handlers, a nil Params (untyped or typed-nil *api.Empty) is
// normalized to &api.Empty{}.
func TypedHandler[P any, R any](fn func(c TypedCall[P]) (R, error)) Handler {
	want := reflect.TypeFor[*P]()
	return func(c *Call) (any, error) {
		if p, ok := DecodeTypedParams[P](c.Params); ok {
			return fn(TypedCall[P]{Call: c, Params: p})
		}
		return nil, fault.New(fault.Internal, "handler params type mismatch: got %T, want %s", c.Params, want)
	}
}

// Typed attaches a TypedHandler to def and records its declared *P in
// def.ParamsType so wiring contract tests can verify it against api.Spec.
func Typed[P any, R any](def OpDef, fn func(c TypedCall[P]) (R, error)) OpDef {
	def.Handler = TypedHandler(fn)
	def.ParamsType = reflect.TypeFor[*P]()
	return def
}

// TypedResourceLoader wraps a strongly-typed resource loader.
// A mismatched params type, or a typed-nil *P other than *api.Empty, returns
// fault.Internal instead of panicking.
func TypedResourceLoader[P any](fn func(ctx context.Context, c Caller, p *P) (Resource, error)) ResourceLoader {
	want := reflect.TypeFor[*P]()
	return func(ctx context.Context, c Caller, params any) (Resource, error) {
		if p, ok := DecodeTypedParams[P](params); ok {
			return fn(ctx, c, p)
		}
		return EmptyResource(), fault.New(fault.Internal, "resource loader params type mismatch: got %T, want %s", params, want)
	}
}
