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

// TypedHandler wraps a strongly-typed operation handler as a module.Handler.
// A mismatched Params type returns fault.Internal instead of panicking.
// For *api.Empty handlers, a nil Params (e.g. direct unit-test calls) is
// normalized to &api.Empty{}.
func TypedHandler[P any, R any](fn func(c TypedCall[P]) (R, error)) Handler {
	want := reflect.TypeFor[*P]()
	return func(c *Call) (any, error) {
		if p, ok := c.Params.(*P); ok {
			return fn(TypedCall[P]{Call: c, Params: p})
		}
		if c.Params == nil && want == emptyParamsType {
			var zero P
			return fn(TypedCall[P]{Call: c, Params: &zero})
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
// A mismatched params type returns fault.Internal instead of panicking.
func TypedResourceLoader[P any](fn func(ctx context.Context, c Caller, p *P) (Resource, error)) ResourceLoader {
	want := reflect.TypeFor[*P]()
	return func(ctx context.Context, c Caller, params any) (Resource, error) {
		if p, ok := params.(*P); ok {
			return fn(ctx, c, p)
		}
		if params == nil && want == emptyParamsType {
			var zero P
			return fn(ctx, c, &zero)
		}
		return EmptyResource(), fault.New(fault.Internal, "resource loader params type mismatch: got %T, want %s", params, want)
	}
}
