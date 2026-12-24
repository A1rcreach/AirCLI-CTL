package wiring

import (
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
)

type itemsModule struct{ defs []module.OpDef }

func (itemsModule) Name() string          { return "items-probe" }
func (m itemsModule) Ops() []module.OpDef { return m.defs }

func probeDef(op api.Op, items *module.ListItems) module.OpDef {
	return module.OpDef{Op: op, Meta: api.OpMeta{Mode: api.ModeAuthorized}, Effect: module.Read, Resource: module.NoResource,
		Items: items, Handler: func(*module.Call) (any, error) { return nil, nil }}
}

// TestItemsShapeGuard: stream Items declare ItemName only, list Items
// declare Names and Keep; every other combination is refused at assembly.
func TestItemsShapeGuard(t *testing.T) {
	stream := module.StreamItems(api.OpNodeShow, module.Node, func(s api.NodeTelemetrySnapshot) string { return s.NodeID })
	list := module.SliceItems(api.OpNodeShow, module.Node, func(s api.NodeTelemetrySnapshot) string { return s.NodeID })

	for _, tc := range []struct {
		name    string
		def     module.OpDef
		wantErr string
	}{
		{"stream with StreamItems", probeDef(api.OpNodeTelemetryStream, stream), ""},
		{"stream without Items", probeDef(api.OpNodeTelemetryStream, nil), ""},
		{"list with SliceItems", probeDef(api.OpNodeTelemetryLatest, list), ""},
		{"list without Items", probeDef(api.OpNodeTelemetryLatest, nil), ""},
		{"stream with list Items", probeDef(api.OpNodeTelemetryStream, list), "stream Items"},
		{"list with stream Items", probeDef(api.OpNodeTelemetryLatest, stream), "list Items"},
		{"stream Items missing ItemName", probeDef(api.OpNodeTelemetryStream, &module.ListItems{Op: api.OpNodeShow}), "stream Items"},
		{"list Items missing Keep", probeDef(api.OpNodeTelemetryLatest, &module.ListItems{Op: api.OpNodeShow, Names: list.Names}), "list Items"},
		{"list Items missing Names", probeDef(api.OpNodeTelemetryLatest, &module.ListItems{Op: api.OpNodeShow, Keep: list.Keep}), "list Items"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Ops(itemsModule{[]module.OpDef{tc.def}})
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want containing %q", err, tc.wantErr)
			}
		})
	}
}

// TestAssembledItemsShapesHold runs the guard over the real module set.
func TestAssembledItemsShapesHold(t *testing.T) {
	app, err := Build(Deps{LoginDecoy: "test"})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, def := range app.Dispatcher.Ops {
		if def.Items != nil {
			n++
		}
		if err := checkItems(def); err != nil {
			t.Errorf("%s: %v", def.Op, err)
		}
	}
	if n == 0 {
		t.Fatal("no Items registered")
	}
}
