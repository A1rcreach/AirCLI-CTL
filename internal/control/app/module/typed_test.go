package module

import (
	"context"
	"reflect"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

func TestTypedHandlerDispatchAndMismatch(t *testing.T) {
	def := Typed(OpDef{Op: api.OpBackupTargetShow}, func(c TypedCall[api.BackupIDParams]) (string, error) {
		return c.Params.ID, nil
	})
	if def.ParamsType != reflect.TypeFor[*api.BackupIDParams]() {
		t.Fatalf("ParamsType=%v want *api.BackupIDParams", def.ParamsType)
	}

	res, err := def.Handler(&Call{Params: &api.BackupIDParams{ID: "t-1"}})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if r, ok := res.(string); !ok || r != "t-1" {
		t.Fatalf("got %#v, want t-1", res)
	}

	if _, err := def.Handler(&Call{Params: &api.Empty{}}); fault.KindOf(err) != fault.Internal {
		t.Fatalf("wrong params kind=%v err=%v, want fault.Internal", fault.KindOf(err), err)
	}
}

func TestTypedHandlerNilEmptyParams(t *testing.T) {
	h := TypedHandler(func(c TypedCall[api.Empty]) (string, error) {
		if c.Params == nil {
			t.Fatal("expected non-nil *api.Empty")
		}
		return "ok", nil
	})
	got, err := h(&Call{Params: nil})
	if err != nil || got != "ok" {
		t.Fatalf("got=(%v, %v) want (ok, nil)", got, err)
	}
}

func TestTypedResourceLoaderDispatchAndMismatch(t *testing.T) {
	loader := TypedResourceLoader(func(_ context.Context, _ Caller, p *api.NameParams) (Resource, error) {
		return NamedResource(Service, p.Name), nil
	})
	res, err := loader(context.Background(), Caller{}, &api.NameParams{Name: "web"})
	if err != nil || res.ID != "web" || res.Type != Service {
		t.Fatalf("got=(%+v, %v)", res, err)
	}
	if _, err := loader(context.Background(), Caller{}, &api.Empty{}); fault.KindOf(err) != fault.Internal {
		t.Fatalf("wrong params kind=%v err=%v, want fault.Internal", fault.KindOf(err), err)
	}
}
