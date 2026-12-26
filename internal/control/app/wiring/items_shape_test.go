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

func probeDef(op api.Op, lf *module.ListFilter, sf *module.StreamFilter) module.OpDef {
	return module.OpDef{
		Op:           op,
		Meta:         api.OpMeta{Mode: api.ModeAuthorized},
		Effect:       module.Read,
		Resource:     module.NoResource,
		ListFilter:   lf,
		StreamFilter: sf,
		Handler:      func(*module.Call) (any, error) { return nil, nil },
	}
}

// TestItemsShapeGuard verifies orthogonality between ListFilter and
// StreamFilter, plus I-13 fail-closed rejection of forwarded streaming ops
// declaring StreamFilter.
func TestItemsShapeGuard(t *testing.T) {
	stream := module.StreamItems(api.OpNodeShow, module.Node, func(s api.NodeTelemetrySnapshot) string { return s.NodeID })
	list := module.SliceItems(api.OpNodeShow, module.Node, func(s api.NodeTelemetrySnapshot) string { return s.NodeID })

	for _, tc := range []struct {
		name    string
		def     module.OpDef
		wantErr string
	}{
		{"hub stream with StreamFilter", probeDef(api.OpNodeTelemetryStream, nil, stream), ""},
		{"hub stream without filter", probeDef(api.OpNodeTelemetryStream, nil, nil), ""},
		{"forwarded stream without filter", probeDef(api.OpSystemEvents, nil, nil), ""},
		{"list with ListFilter", probeDef(api.OpNodeTelemetryLatest, list, nil), ""},
		{"list without filter", probeDef(api.OpNodeTelemetryLatest, nil, nil), ""},
		{"both ListFilter and StreamFilter", probeDef(api.OpNodeTelemetryStream, list, stream), "cannot declare both"},
		{"stream with ListFilter", probeDef(api.OpNodeTelemetryStream, list, nil), "stream op cannot declare ListFilter"},
		{"non-stream with StreamFilter", probeDef(api.OpNodeTelemetryLatest, nil, stream), "non-stream op cannot declare StreamFilter"},
		{"StreamFilter missing ItemName", probeDef(api.OpNodeTelemetryStream, nil, &module.StreamFilter{ItemScope: module.ItemScope{Op: api.OpNodeShow}}), "StreamFilter must declare ItemName"},
		{"forwarded stream with StreamFilter (I-13)", probeDef(api.OpSystemEvents, nil, stream), "forwarded stream op cannot declare StreamFilter"},
		{"ListFilter missing Keep", probeDef(api.OpNodeTelemetryLatest, &module.ListFilter{ItemScope: module.ItemScope{Op: api.OpNodeShow}, Names: list.Names}, nil), "ListFilter must declare Names and Keep"},
		{"ListFilter missing Names", probeDef(api.OpNodeTelemetryLatest, &module.ListFilter{ItemScope: module.ItemScope{Op: api.OpNodeShow}, Keep: list.Keep}, nil), "ListFilter must declare Names and Keep"},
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
	listCount, streamCount := 0, 0
	for _, def := range app.Dispatcher.Ops {
		if def.ListFilter != nil {
			listCount++
		}
		if def.StreamFilter != nil {
			streamCount++
		}
		if err := checkItemFilters(def); err != nil {
			t.Errorf("%s: %v", def.Op, err)
		}
	}
	if listCount == 0 || streamCount == 0 {
		t.Fatalf("expected both ListFilter (%d) and StreamFilter (%d) registered", listCount, streamCount)
	}
}
