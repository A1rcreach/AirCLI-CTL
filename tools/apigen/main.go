// Command apigen generates the API contract from the code: every
// operation's name, policy class, effect, confirmation tier, resource,
// framing, params and result structure, the error codes, the reason words
// and the setting items. It writes internal/contract/contract.json and
// contract.ts. Its test fails while the committed files are not what the
// code generates.
//
//	go run ./tools/apigen
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/wiring"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/authz"
	ctlmodule "github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	ctlwiring "github.com/A1rcreach/AirCLI-CTL/internal/control/app/wiring"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/i18n"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/atomicfs"
)

// Dir is where the contract lives, relative to the repository root.
const Dir = "internal/contract"

func writeAllAtomic(root string, js, ts, opmeta []byte) error {
	targets := []struct {
		path string
		data []byte
	}{
		{filepath.Join(root, Dir, "contract.json"), js},
		{filepath.Join(root, Dir, "contract.ts"), ts},
		{filepath.Join(root, "internal/api/opmeta_gen.go"), opmeta},
	}
	type backup struct {
		existed bool
		data    []byte
		mode    os.FileMode
	}
	backups := make([]backup, len(targets))
	slots := make([]*atomicfs.FileSlot, 0, len(targets))
	abortAll := func() {
		for _, s := range slots {
			_ = s.Abort()
		}
	}
	for i, t := range targets {
		if len(t.data) == 0 {
			abortAll()
			return fmt.Errorf("empty generated artifact for %s", t.path)
		}
		if info, err := os.Stat(t.path); err == nil {
			orig, rerr := os.ReadFile(t.path)
			if rerr != nil {
				abortAll()
				return fmt.Errorf("backup %s: %w", t.path, rerr)
			}
			backups[i] = backup{existed: true, data: orig, mode: info.Mode().Perm()}
		} else if !errors.Is(err, os.ErrNotExist) {
			abortAll()
			return fmt.Errorf("stat %s: %w", t.path, err)
		}
		s, err := atomicfs.ReserveSlot(t.path, 0o644)
		if err != nil {
			abortAll()
			return err
		}
		slots = append(slots, s)
	}
	committed := make([]int, 0, len(slots))
	for i, s := range slots {
		if err := s.Commit(targets[i].data); err != nil {
			abortAll()
			var compErrs []error
			// The failing slot may itself have been renamed into place before
			// its directory sync failed, so roll it back too (restoring the
			// previous bytes is idempotent, removing a never-published target is a no-op).
			rollback := append(committed[:len(committed):len(committed)], i)
			for j := len(rollback) - 1; j >= 0; j-- {
				idx := rollback[j]
				b := backups[idx]
				if b.existed {
					mode := b.mode
					if mode == 0 {
						mode = 0o644
					}
					if rerr := atomicfs.WriteFile(targets[idx].path, b.data, mode); rerr != nil {
						compErrs = append(compErrs, fmt.Errorf("restore %s: %w", targets[idx].path, rerr))
					}
				} else if rerr := os.Remove(targets[idx].path); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
					compErrs = append(compErrs, fmt.Errorf("remove %s: %w", targets[idx].path, rerr))
				}
			}
			return errors.Join(append([]error{err}, compErrs...)...)
		}
		committed = append(committed, i)
	}
	return nil
}

func main() {
	root := flag.String("root", ".", "repository root")
	flag.Parse()
	in, err := collect()
	if err == nil {
		var js, ts []byte
		if js, ts, err = Generate(in); err == nil {
			err = writeAllAtomic(*root, js, ts, GenerateOpMeta(in))
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "apigen:", err)
		os.Exit(1)
	}
}

// Op is what the contract says of one operation beyond its wire types.
type Op struct {
	Meta     api.OpMeta
	Fields   []string
	Effect   string // read | write | self_service
	Confirm  string // none | standard | critical
	Spec     api.Spec
	Resource api.Target
}

// Input is everything the contract is generated from.
type Input struct {
	Ops         map[api.Op]Op
	Envelopes   map[string]reflect.Type
	ErrorCodes  []string
	ReasonCodes []string
	Settings    []api.SettingItem
	Messages    []Message
}

// MessagePrefixes are the catalog keys the backend's texts use: titles
// and bodies of notifications, the reasons of decisions, the steps of
// their traces, the details of API errors, and success receipts.
var MessagePrefixes = []string{"notify.", "reason.", "trace.", "err.detail.", "result."}

// Message is one catalog text the backend's texts (api.Text, reason
// codes) name: its key, its placeholders and its text in every locale.
type Message struct {
	Key    string            `json:"key"`
	Params []i18n.Param      `json:"params"`
	Text   map[string]string `json:"text"`
}

// messages reads the backend's texts from the catalog.
func messages() []Message {
	var out []Message
	for _, k := range i18n.For("en").Keys() {
		if !slices.ContainsFunc(MessagePrefixes, func(p string) bool { return strings.HasPrefix(k, p) }) {
			continue
		}
		m := Message{Key: k, Text: map[string]string{}}
		for _, l := range i18n.Locales() {
			s, _ := i18n.For(l).Lookup(k)
			m.Text[l] = s
		}
		m.Params = i18n.Params(m.Text["en"])
		if m.Params == nil {
			m.Params = []i18n.Param{}
		}
		out = append(out, m)
	}
	return out
}

// collect reads the input from the code: the operation table, both
// planes' module tables (as their wiring assembles them, on no real
// dependencies), the error codes, the reason words and the setting
// catalog.
func collect() (Input, error) {
	if err := api.ValidateOps(); err != nil {
		return Input{}, err
	}
	in := Input{
		Ops: map[api.Op]Op{},
		Envelopes: map[string]reflect.Type{
			"request":       reflect.TypeFor[api.Request](),
			"response":      reflect.TypeFor[api.Response](),
			"error":         reflect.TypeFor[api.Error](),
			"session_input": reflect.TypeFor[api.SessionInput](),
		},
		ReasonCodes: slices.Concat(authz.ReasonCodes, access.ReasonCodes),
	}
	slices.Sort(in.ReasonCodes)
	in.ReasonCodes = slices.Compact(in.ReasonCodes)
	for _, c := range api.Codes {
		in.ErrorCodes = append(in.ErrorCodes, string(c))
	}
	daemon, err := wiring.Build(wiring.Deps{})
	if err != nil {
		return Input{}, fmt.Errorf("daemon tables: %w", err)
	}
	ctl, err := ctlwiring.Inspect()
	if err != nil {
		return Input{}, fmt.Errorf("control-plane tables: %w", err)
	}
	for op, spec := range api.Ops {
		o := Op{Spec: spec, Resource: spec.Resource}
		if d, ok := ctl.Ops[op]; ok {
			o.Meta = d.Meta
			o.Fields = slices.Clone(d.Fields)
			o.Confirm = d.Confirm.String()
			eff := map[ctlmodule.Effect]api.Effect{
				ctlmodule.Read:        api.EffectRead,
				ctlmodule.Write:       api.EffectWrite,
				ctlmodule.SelfService: api.EffectSelfService,
			}[d.Effect]
			if eff != spec.Effect {
				return Input{}, fmt.Errorf("control-plane operation %s: module effect %q disagrees with api.Spec.Effect %q", op, eff, spec.Effect)
			}
			o.Effect = string(eff)
		} else {
			// A daemon operation: authorization metadata and effect come from
			// the daemon module table, or explicit dispatcher-owned internal ops.
			eff := api.EffectRead
			if d, ok := daemon.Ops[op]; ok {
				o.Meta = api.OpMeta{Mode: d.Meta.Mode.String(), OwnerRelation: d.Meta.OwnerRelation, ExplicitOnly: d.Meta.ExplicitOnly}
				if d.Effect.Write() {
					eff = api.EffectWrite
				}
			} else if op == api.OpStateTarget {
				o.Meta = api.OpMeta{Mode: api.ModeInternal}
			} else {
				return Input{}, fmt.Errorf("daemon operation %s has no definition or metadata", op)
			}
			if eff != spec.Effect {
				return Input{}, fmt.Errorf("daemon operation %s: module effect %q disagrees with api.Spec.Effect %q", op, eff, spec.Effect)
			}
			o.Confirm = spec.Confirm.String()
			o.Effect = string(eff)
		}
		in.Ops[op] = o
	}
	in.Settings = ctl.Settings
	in.Messages = messages()
	return in, nil
}

// Type is the structure of a JSON value.
type Type struct {
	Kind   string   `json:"kind"` // string | integer | number | boolean | unknown | array | map | ref | object | enum
	Elem   *Type    `json:"elem,omitempty"`
	Ref    string   `json:"ref,omitempty"`
	Fields []Field  `json:"fields,omitempty"`
	Values []string `json:"values,omitempty"` // kind=enum: also listed in Doc.Enums under Ref
}

// Field is one member of an object.
type Field struct {
	Name     string `json:"name"`
	Type     Type   `json:"type"`
	Optional bool   `json:"optional"`
}

// OpDoc is one operation in contract.json.
type OpDoc struct {
	Plane         string   `json:"plane"`
	Mode          string   `json:"mode"`
	OwnerRelation bool     `json:"owner_relation,omitempty"`
	ExplicitOnly  bool     `json:"explicit_only,omitempty"`
	Fields        []string `json:"fields,omitempty"`
	Effect        string   `json:"effect"`
	Confirm       string   `json:"confirm"`
	Stream        bool     `json:"stream"`
	Session       bool     `json:"session,omitempty"`
	Sensitive     bool     `json:"sensitive"`
	NodeLocal     bool     `json:"node_local,omitempty"`
	Resource      Resource `json:"resource"`
	Params        Type     `json:"params"`
	Result        Type     `json:"result"`
}

// Resource is what an operation acts on.
type Resource struct {
	Kind  string `json:"kind"`
	Field string `json:"field"`
}

// Setting is one setting item: its key and the values it takes.
type Setting struct {
	Key      string          `json:"key"`
	Scope    string          `json:"scope"`
	Kind     string          `json:"kind"`
	Default  json.RawMessage `json:"default"`
	Min      *int64          `json:"min,omitempty"`
	Max      *int64          `json:"max,omitempty"`
	Step     *int64          `json:"step,omitempty"`
	Values   []string        `json:"values,omitempty"`
	Pattern  string          `json:"pattern,omitempty"`
	MaxItems int             `json:"max_items,omitempty"`
}

// ExtDoc is one extension of a runtime: its descriptor and operation.
type ExtDoc struct {
	Op string `json:"op"`
	api.ExtDescriptor
}

// Doc is contract.json.
type Doc struct {
	Ops map[string]OpDoc `json:"ops"`
	// Extensions are the runtimes' own operations (each also in Ops) and
	// Panels the detail tabs their reads fill.
	Extensions []ExtDoc              `json:"extensions"`
	Panels     []api.PanelDescriptor `json:"panels"`
	// Runtimes are the runtimes services live in and the facts the
	// console renders their choices and rules from (api.Runtimes).
	Runtimes []api.RuntimeDescriptor `json:"runtimes"`
	// Envelopes are the wire framing envelope structures (request, response,
	// error, session_input) so any envelope change rotates contract.Fingerprint.
	Envelopes map[string][]Field `json:"envelopes"`
	Types     map[string][]Field `json:"types"`
	// Enums are the named closed string sets wire fields use (Effect,
	// ConfirmTier, ExtScope, Danger, Undo).
	Enums map[string][]string `json:"enums"`
	// Constants are named string values the wire and the console share
	// (channel names for cert.channel.*).
	Constants   map[string]string `json:"constants"`
	ErrorCodes  []string          `json:"error_codes"`
	ReasonCodes []string          `json:"reason_codes"`
	Settings    []Setting         `json:"settings"`
	// Messages are the catalog texts api.Text keys and reason codes
	// (reason.<code>) name, with their placeholders.
	Messages []Message `json:"messages"`
}

// Generate renders the contract: contract.json (sorted keys and lists,
// so the same input gives the same bytes) and contract.ts.
func Generate(in Input) ([]byte, []byte, error) {
	doc := Doc{Ops: map[string]OpDoc{}, Envelopes: map[string][]Field{}, Types: map[string][]Field{}, Enums: map[string][]string{},
		Constants: map[string]string{
			"ChannelCTL":         api.ChannelCTL,
			"ChannelRemote":      api.ChannelRemote,
			"SessionChannelPath": api.SessionChannelPath,
			"SessionProtocol":    api.SessionProtocol,
		},
		Runtimes:   slices.Clone(api.Runtimes),
		ErrorCodes: sorted(in.ErrorCodes), ReasonCodes: sorted(in.ReasonCodes)}
	tr := &translator{types: doc.Types, enums: doc.Enums, visiting: map[string]bool{}}
	// Extensions are marshaled as their own table, not through Types; still
	// export the closed sets their fields use.
	for typ, vals := range stringEnums {
		doc.Enums[typ.Name()] = slices.Clone(vals)
	}
	for op, o := range in.Ops {
		if o.Spec.New == nil || o.Spec.Result == nil {
			return nil, nil, fmt.Errorf("%s: no params or result type", op)
		}
		params, err := tr.of(reflect.TypeOf(o.Spec.New()).Elem())
		if err != nil {
			return nil, nil, fmt.Errorf("%s params: %w", op, err)
		}
		result, err := tr.of(o.Spec.Result)
		if err != nil {
			return nil, nil, fmt.Errorf("%s result: %w", op, err)
		}
		doc.Ops[string(op)] = OpDoc{
			Plane:         o.Spec.Plane.String(),
			Mode:          o.Meta.Mode,
			OwnerRelation: o.Meta.OwnerRelation,
			ExplicitOnly:  o.Meta.ExplicitOnly,
			Fields:        slices.Clone(o.Fields),
			Effect:        o.Effect,
			Confirm:       o.Confirm,
			Stream:        o.Spec.Stream,
			Session:       o.Spec.Session,
			Sensitive:     o.Spec.Sensitive,
			NodeLocal:     o.Spec.Locality == api.LocalityNodeLocal,
			Resource:      Resource{Kind: string(o.Resource.Of()), Field: o.Resource.Field},
			Params:        params,
			Result:        result,
		}
	}
	for _, name := range sorted(slices.Collect(func(yield func(string) bool) {
		for k := range in.Envelopes {
			if !yield(k) {
				return
			}
		}
	})) {
		fields, err := tr.fields(in.Envelopes[name])
		if err != nil {
			return nil, nil, fmt.Errorf("envelope %s: %w", name, err)
		}
		doc.Envelopes[name] = fields
	}
	for _, s := range in.Settings {
		doc.Settings = append(doc.Settings, Setting{Key: s.Key, Scope: s.Scope, Kind: s.Kind, Default: s.Default, Min: s.Min, Max: s.Max, Step: s.Step,
			Values: s.Values, Pattern: s.Pattern, MaxItems: s.MaxItems})
	}
	sort.Slice(doc.Settings, func(i, j int) bool { return doc.Settings[i].Key < doc.Settings[j].Key })
	doc.Messages = slices.Clone(in.Messages)
	sort.Slice(doc.Messages, func(i, j int) bool { return doc.Messages[i].Key < doc.Messages[j].Key })
	for _, d := range api.Extensions {
		if !d.PlanOnly {
			if d.Params == nil {
				d.Params = []api.ExtParam{}
			}
			doc.Extensions = append(doc.Extensions, ExtDoc{Op: string(d.Op()), ExtDescriptor: d})
		}
	}
	sort.Slice(doc.Extensions, func(i, j int) bool { return doc.Extensions[i].Op < doc.Extensions[j].Op })
	doc.Panels = slices.Clone(api.Panels)
	sort.Slice(doc.Panels, func(i, j int) bool { return doc.Panels[i].ID < doc.Panels[j].ID })
	js, err := json.MarshalIndent(doc, "", " ")
	if err != nil {
		return nil, nil, err
	}
	js = append(js, '\n')
	return js, typescript(doc, fingerprint(js)), nil
}

func sorted(s []string) []string {
	out := slices.Clone(s)
	slices.Sort(out)
	return out
}

// translator turns Go types into contract types, naming each struct type
// once in types.
type translator struct {
	types    map[string][]Field
	enums    map[string][]string
	visiting map[string]bool
}

// stringEnums are the named string types whose values the contract exports.
var stringEnums = map[reflect.Type][]string{
	reflect.TypeFor[api.Effect]():      {string(api.EffectRead), string(api.EffectWrite), string(api.EffectSelfService)},
	reflect.TypeFor[api.ConfirmTier](): {string(api.ConfirmTierNone), string(api.ConfirmTierStandard), string(api.ConfirmTierCritical)},
	reflect.TypeFor[api.ExtScope]():    {string(api.ExtScopeService), string(api.ExtScopeRuntime)},
	reflect.TypeFor[api.Danger]():      {string(api.DangerNormal), string(api.DangerHigh)},
	reflect.TypeFor[api.Undo]():        {string(api.UndoReversible), string(api.UndoFinal)},
}

var rawMessage = reflect.TypeFor[json.RawMessage]()

func (tr *translator) of(t reflect.Type) (Type, error) {
	if t == rawMessage {
		return Type{Kind: "unknown"}, nil
	}
	if t.String() == "time.Time" {
		return Type{Kind: "string"}, nil
	}
	switch t.Kind() {
	case reflect.Pointer:
		return tr.of(t.Elem())
	case reflect.String:
		if vals, ok := stringEnums[t]; ok {
			tr.enums[t.Name()] = slices.Clone(vals)
			return Type{Kind: "enum", Ref: t.Name(), Values: slices.Clone(vals)}, nil
		}
		return Type{Kind: "string"}, nil
	case reflect.Bool:
		return Type{Kind: "boolean"}, nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return Type{Kind: "integer"}, nil
	case reflect.Float32, reflect.Float64:
		return Type{Kind: "number"}, nil
	case reflect.Interface:
		return Type{Kind: "unknown"}, nil
	case reflect.Slice, reflect.Array:
		if t.Elem().Kind() == reflect.Uint8 {
			return Type{Kind: "string"}, nil // base64
		}
		e, err := tr.of(t.Elem())
		return Type{Kind: "array", Elem: &e}, err
	case reflect.Map:
		if t.Key().Kind() != reflect.String {
			return Type{}, fmt.Errorf("map key %v is not a string", t.Key())
		}
		e, err := tr.of(t.Elem())
		return Type{Kind: "map", Elem: &e}, err
	case reflect.Struct:
		if t.Name() == "" {
			fields, err := tr.fields(t)
			if err != nil {
				return Type{}, err
			}
			return Type{Kind: "object", Fields: fields}, nil
		}
		name := t.Name()
		if t.PkgPath() != reflect.TypeFor[api.Empty]().PkgPath() {
			name = filepath.Base(t.PkgPath()) + "_" + name
		}
		if _, ok := tr.types[name]; ok || tr.visiting[name] {
			return Type{Kind: "ref", Ref: name}, nil
		}
		if tr.visiting == nil {
			tr.visiting = map[string]bool{}
		}
		tr.visiting[name] = true
		fields, err := tr.fields(t)
		delete(tr.visiting, name)
		if err != nil {
			return Type{}, err
		}
		tr.types[name] = fields
		return Type{Kind: "ref", Ref: name}, nil
	}
	return Type{}, fmt.Errorf("unsupported type %v", t)
}

// fields are the JSON members of a struct type: exported fields by their
// json names, embedded structs flattened, omitempty or a pointer optional.
func (tr *translator) fields(t reflect.Type) ([]Field, error) {
	out := []Field{}
	for i := range t.NumField() {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		name, opts, _ := strings.Cut(tag, ",")
		if tag == "-" || !f.IsExported() && !f.Anonymous {
			continue
		}
		if f.Anonymous && name == "" && f.Type.Kind() == reflect.Struct {
			inner, err := tr.fields(f.Type)
			if err != nil {
				return nil, err
			}
			out = append(out, inner...)
			continue
		}
		if !f.IsExported() {
			continue
		}
		if name == "" {
			name = f.Name
		}
		ft, err := tr.of(f.Type)
		if err != nil {
			return nil, fmt.Errorf("%s.%s: %w", t.Name(), f.Name, err)
		}
		out = append(out, Field{Name: name, Type: ft, Optional: strings.Contains(","+opts+",", ",omitempty,") || f.Type.Kind() == reflect.Pointer})
	}
	return out, nil
}

// GenerateOpMeta renders internal/api/opmeta_gen.go from the single
// collected operation metadata table for every non-control-plane operation.
func GenerateOpMeta(in Input) []byte {
	var ops []api.Op
	for op := range in.Ops {
		if op.Control() {
			continue
		}
		ops = append(ops, op)
	}
	sort.Slice(ops, func(i, j int) bool { return ops[i] < ops[j] })
	var b strings.Builder
	b.WriteString("// Code generated by tools/apigen from the daemon operation table. DO NOT EDIT.\n\npackage api\n\nfunc init() {\n")
	for _, op := range ops {
		m := in.Ops[op].Meta
		fmt.Fprintf(&b, "\t{\n\t\ts := Ops[%q]\n\t\ts.Meta = OpMeta{Mode: %q, OwnerRelation: %v, ExplicitOnly: %v}\n\t\tOps[%q] = s\n\t}\n", op, m.Mode, m.OwnerRelation, m.ExplicitOnly, op)
	}
	b.WriteString("}\n")
	return []byte(b.String())
}
