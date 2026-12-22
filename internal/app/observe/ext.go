package observe

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/redact"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// ext answers an extension read (state.ext): the descriptor names a read
// of the runtime, its params decode strictly into the descriptor's type,
// a service-scope read acts on the registered service's object when its
// backend describes it possible now, a runtime-scope one on a ready
// runtime. A log the read returns is redacted like state.logs.
func (m *Module) ext(c *module.Call) (any, error) {
	p := c.Params.(*api.ExtCall)
	d, ok := api.Extension(p.Runtime, p.Name)
	if !ok || d.PlanOnly || d.Write() {
		return nil, fault.User(fault.Invalid, "err.detail.service.has_no_extension_read", map[string]string{"name": fmt.Sprint(p.Runtime), "read": fmt.Sprint(p.Name)}, "%s has no extension read %q", p.Runtime, p.Name)
	}
	if err := module.ExtParams(d, p.Params); err != nil {
		return nil, err
	}
	b, err := m.Backends.For(spi.RuntimeKind(p.Runtime))
	if err != nil {
		return nil, err
	}
	x, ok := b.(spi.Extension)
	if !ok {
		return nil, fault.User(fault.Unsupported, "err.detail.host.runtime_has_no_extensions", map[string]string{"runtime": fmt.Sprint(p.Runtime)}, "runtime %s has no extensions", p.Runtime)
	}
	var ref *spi.Ref
	if d.Scope == api.ExtScopeService {
		s, sb, err := m.registered(c.Ctx, p.Service)
		if err != nil {
			return nil, err
		}
		if sb.Kind() != b.Kind() {
			return nil, fault.User(fault.Invalid, "err.detail.service.is_not_a_service", map[string]string{"service": fmt.Sprint(p.Service), "value": fmt.Sprint(p.Runtime)}, "service %s is not a %s service", p.Service, p.Runtime)
		}
		r := module.BackendRef(s.Ref)
		ob, err := b.Observe(c.Ctx, r)
		if err != nil {
			return nil, err
		}
		if sup := b.Describe(c.Ctx, r, ob).Ext[d.Name]; !sup.OK {
			return nil, refuseText(sup.Reason, "%s of service %s: %s", d.Name, p.Service, sup.Reason.Key)
		}
		ref = &r
	} else if st := b.Probe(c.Ctx); st.State != spi.RuntimeReady {
		return nil, refuseText(st.Reason, "runtime %s is %s: %s", p.Runtime, st.State, st.Reason.Key)
	} else if why, off := st.Unsupported[d.Name]; off {
		return nil, refuseText(why, "%s of runtime %s: %s", d.Name, p.Runtime, why.Key)
	}
	raw, err := x.ExtRead(c.Ctx, ref, d.Name, p.Params)
	if err != nil {
		return nil, err
	}
	if d.Result == reflect.TypeFor[api.ExtLogsExportResult]() {
		var lr api.ExtLogsExportResult
		if err := json.Unmarshal(raw, &lr); err != nil {
			return nil, fault.User(fault.ServiceFailed, "err.detail.service.unreadable_answer", map[string]string{"name": fmt.Sprint(d.Name)}, "%s: unreadable answer: %v", d.Name, err)
		}
		lines := strings.Split(lr.Text, "\n")
		for i, l := range lines {
			lines[i] = redact.Line(l)
		}
		lr.Text = strings.Join(lines, "\n")
		if raw, err = json.Marshal(lr); err != nil {
			return nil, err
		}
	}
	return api.ExtAnswer{Result: raw}, nil
}
