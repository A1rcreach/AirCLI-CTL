package api

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

// Every extension operation declares its parameters: exactly the fields
// of its params type but a service-scope one's name, each of a kind that
// fits the field's type, an enum with its choices and a default among
// them.
func TestExtParamsMatchTypes(t *testing.T) {
	for _, d := range Extensions {
		if d.PlanOnly {
			continue
		}
		pt := reflect.TypeOf(d.New()).Elem()
		var fields []string
		kinds := map[string]reflect.Kind{}
		for i := range pt.NumField() {
			f := pt.Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if d.Scope == ExtScopeService && name == "name" {
				continue
			}
			fields = append(fields, name)
			kinds[name] = f.Type.Kind()
		}
		var declared []string
		for _, p := range d.Params {
			declared = append(declared, p.Name)
			want := map[string]reflect.Kind{ExtParamString: reflect.String, ExtParamEnum: reflect.String, ExtParamSecretRef: reflect.String,
				ExtParamBool: reflect.Bool, ExtParamInt: reflect.Int, ExtParamList: reflect.Slice}[p.Kind]
			got := kinds[p.Name]
			if got == reflect.Int64 {
				got = reflect.Int
			}
			if want == 0 || got != want {
				t.Errorf("%s: param %s is %q, its field a %s", d.Op(), p.Name, p.Kind, got)
			}
			if (p.Kind == ExtParamEnum) != (len(p.Values) > 0) {
				t.Errorf("%s: param %s: values %v for kind %q", d.Op(), p.Name, p.Values, p.Kind)
			}
			if s, ok := p.Default.(string); ok && p.Kind == ExtParamEnum && !slices.Contains(p.Values, s) {
				t.Errorf("%s: param %s: default %q is not a choice", d.Op(), p.Name, s)
			}
			if p.Min != nil && p.Kind != ExtParamInt {
				t.Errorf("%s: param %s: a minimum on a %q", d.Op(), p.Name, p.Kind)
			}
		}
		if !slices.Equal(fields, declared) {
			t.Errorf("%s: params %v, fields %v", d.Op(), declared, fields)
		}
	}
}
