// Package setting describes the configuration items the modules declare
// (module.Configurer): who holds a value (a user item: every account its
// own; a system item: one for the whole system, administrators only), its
// type and range, its default and how the panels group it. The registry
// joins the modules' declarations and checks them at start; the values
// themselves are JSON text (stored by app/setting). Pure: no I/O.
package setting

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
)

// Key names an item: "<owner>.<name>", owner being the declaring set's.
type Key string

// Kind is the type of an item's value.
type Kind string

const (
	Int  Kind = "int"  // Min..Max in steps of Step (from Min)
	Bool Kind = "bool" // true / false
	Enum Kind = "enum" // one of Values
	List Kind = "list" // an ordered list of distinct elements (of Values, or matching Pattern), at most MaxItems
)

// Scope says whose value an item holds and who may change it.
type Scope string

const (
	Account Scope = "account" // one value per account, the account changes it (within the policy)
	System  Scope = "system"  // one value for the system, administrators change it
)

// Category groups items in the panels; each scope has its own.
type Category string

const (
	Appearance    Category = "appearance"
	Locale        Category = "locale"
	Interaction   Category = "interaction"
	Notifications Category = "notifications"
	Lists         Category = "lists"
	Layout        Category = "layout"
	Security      Category = "security"
	Operations    Category = "operations"
	Plugins       Category = "plugins"
)

// categories are the valid categories of each scope, in panel order.
var categories = map[Scope][]Category{
	Account: {Appearance, Locale, Interaction, Notifications, Lists, Layout, Plugins},
	System:  {Security, Operations, Plugins},
}

// Categories returns a scope's categories in panel order.
func Categories(s Scope) []Category { return slices.Clone(categories[s]) }

// Desc describes one item.
type Desc struct {
	Key   Key
	Scope Scope
	Kind  Kind
	// Default is the value while nobody set one, as canonical JSON
	// ("1200", "true", "\"dark\"", "[\"name\",\"phase\"]").
	Default        string
	Min, Max, Step int64    // Int
	Values         []string // Enum: the choices; List: the elements
	// Pattern is the syntax of a List's free elements (a regular
	// expression the whole element matches) when it has no Values.
	Pattern  string
	MaxItems int // List
	Category Category
	Order    int  // order within the category
	Security bool // security relevant
	Lockable bool // an administrator may lock it (Account only)
	Floor    bool // an administrator may set a floor (Account, Int, Security only)
	// Public sends a System item to every signed-in account (setting.show);
	// the others only administrators see (setting.system.show).
	Public bool
}

// Check validates a value (JSON text) and returns it canonical.
func (d Desc) Check(raw string) (string, error) {
	bad := func(key, diagnostic string, args map[string]string) (string, error) {
		if args == nil {
			args = map[string]string{}
		}
		args["key"] = string(d.Key)
		return "", fault.User(fault.Invalid, key, args, "%s", diagnostic)
	}
	switch d.Kind {
	case Int:
		var v int64
		if err := jsonstrict.Decode([]byte(raw), &v); err != nil {
			return bad("err.detail.setting.not_whole_number", fmt.Sprintf("%s: %s is not a whole number", d.Key, raw), map[string]string{"value": raw})
		}
		if v < d.Min || v > d.Max || (d.Step > 0 && (v-d.Min)%d.Step != 0) {
			step := max(d.Step, 1)
			return bad("err.detail.setting.not_in_range", fmt.Sprintf("%s: %d is not in %d..%d in steps of %d", d.Key, v, d.Min, d.Max, step), map[string]string{"value": fmt.Sprint(v), "min": fmt.Sprint(d.Min), "max": fmt.Sprint(d.Max), "step": fmt.Sprint(step)})
		}
		return fmt.Sprint(v), nil
	case Bool:
		var v bool
		if err := jsonstrict.Decode([]byte(raw), &v); err != nil {
			return bad("err.detail.setting.not_bool", fmt.Sprintf("%s: %s is not true or false", d.Key, raw), map[string]string{"value": raw})
		}
		return fmt.Sprint(v), nil
	case Enum:
		var v string
		if err := jsonstrict.Decode([]byte(raw), &v); err != nil || !slices.Contains(d.Values, v) {
			values := strings.Join(d.Values, ", ")
			return bad("err.detail.setting.not_enum", fmt.Sprintf("%s: %s is not one of %s", d.Key, raw, values), map[string]string{"value": raw, "values": values})
		}
		return quote(v), nil
	case List:
		var v []string
		if err := jsonstrict.Decode([]byte(raw), &v); err != nil || v == nil {
			return bad("err.detail.setting.not_list", fmt.Sprintf("%s: %s is not a list of strings", d.Key, raw), map[string]string{"value": raw})
		}
		if len(v) > d.MaxItems {
			return bad("err.detail.setting.too_many", fmt.Sprintf("%s: %d elements, at most %d", d.Key, len(v), d.MaxItems), map[string]string{"n": fmt.Sprint(len(v)), "max": fmt.Sprint(d.MaxItems)})
		}
		seen := map[string]bool{}
		for _, e := range v {
			if seen[e] {
				return bad("err.detail.setting.repeated", fmt.Sprintf("%s: element %q is repeated", d.Key, e), map[string]string{"element": e})
			}
			seen[e] = true
			if d.Pattern != "" {
				if !regexp.MustCompile(`^(?:` + d.Pattern + `)$`).MatchString(e) {
					return bad("err.detail.setting.pattern", fmt.Sprintf("%s: element %q does not match %s", d.Key, e, d.Pattern), map[string]string{"element": e, "pattern": d.Pattern})
				}
			} else if !slices.Contains(d.Values, e) {
				values := strings.Join(d.Values, ", ")
				return bad("err.detail.setting.unknown_element", fmt.Sprintf("%s: element %q is unknown (elements: %s)", d.Key, e, values), map[string]string{"element": e, "values": values})
			}
		}
		b, _ := json.Marshal(v)
		return string(b), nil
	}
	return bad("err.detail.setting.unknown_kind", fmt.Sprintf("%s: unknown kind %q", d.Key, d.Kind), map[string]string{"kind": string(d.Kind)})
}

// IntValue is the number a canonical Int value holds.
func IntValue(raw string) (int64, error) {
	var v int64
	if err := jsonstrict.Decode([]byte(raw), &v); err != nil {
		return 0, err
	}
	return v, nil
}

func quote(s string) string { b, _ := json.Marshal(s); return string(b) }

// Set is one module's declaration.
type Set struct {
	// Owner is the keys' prefix, unique in the registry.
	Owner string
	Items []Desc
}

// Default is the default of one of the set's items (panics on a key the
// set does not declare: a programming error).
func (s Set) Default(k Key) string {
	for _, d := range s.Items {
		if d.Key == k {
			return d.Default
		}
	}
	panic("setting: " + string(k) + " is not declared by " + s.Owner)
}

// Texts says whether a text key exists in every locale.
type Texts func(key string) bool

// TextKeys are the text keys an item needs: title, help, and one per value
// of an Enum or List.
func TextKeys(d Desc) []string {
	base := "setting." + string(d.Key)
	keys := []string{base + ".title", base + ".help"}
	if d.Kind == Enum || d.Kind == List {
		for _, v := range d.Values {
			keys = append(keys, base+".v."+v)
		}
	}
	return keys
}

// CategoryText is the text key of a category's name.
func CategoryText(c Category) string { return "setting.category." + string(c) }

// Registry is every declared item, by scope, category and order.
type Registry struct {
	items []Desc
	byKey map[Key]Desc
}

// NewRegistry checks and joins the sets: owners unique and plain; keys
// "<owner>.<name>" and unique; the default passes Check and is canonical;
// the category belongs to the scope; Lockable and Floor only on Account items,
// Floor only on a security relevant Int; Public only on System items;
// every key, value and used category has its texts.
func NewRegistry(texts Texts, sets ...Set) (*Registry, error) {
	r := &Registry{byKey: map[Key]Desc{}}
	var problems []string
	owners := map[string]bool{}
	used := map[Category]bool{}
	for _, s := range sets {
		if s.Owner == "" || strings.ContainsAny(s.Owner, ". ") || owners[s.Owner] {
			problems = append(problems, fmt.Sprintf("owner %q empty, dotted or declared twice", s.Owner))
		}
		owners[s.Owner] = true
		for _, d := range s.Items {
			k := string(d.Key)
			p := func(format string, a ...any) { problems = append(problems, k+": "+fmt.Sprintf(format, a...)) }
			if !strings.HasPrefix(k, s.Owner+".") || len(k) == len(s.Owner)+1 {
				p("not under the owner %s", s.Owner)
			}
			if _, dup := r.byKey[d.Key]; dup {
				p("declared twice")
			}
			if c, err := d.Check(d.Default); err != nil || c != d.Default {
				p("default %s invalid or not canonical", d.Default)
			}
			if d.Kind == List {
				if _, err := regexp.Compile(d.Pattern); err != nil || (d.Pattern == "") == (len(d.Values) == 0) || d.MaxItems < 1 {
					p("a list has elements (values) or a valid pattern, not both, and max_items")
				}
			}
			if d.Kind == Int && (d.Min > d.Max || d.Step < 1) {
				p("range %d..%d step %d", d.Min, d.Max, d.Step)
			}
			if !slices.Contains(categories[d.Scope], d.Category) {
				p("category %q is not one of scope %q", d.Category, d.Scope)
			}
			if (d.Lockable || d.Floor) && d.Scope != Account {
				p("only a user item can be locked or floored")
			}
			if d.Floor && (d.Kind != Int || !d.Security) {
				p("only a security relevant int can have a floor")
			}
			if d.Public && d.Scope != System {
				p("only a system item can be public")
			}
			for _, t := range TextKeys(d) {
				if !texts(t) {
					p("no text %s", t)
				}
			}
			used[d.Category] = true
			r.byKey[d.Key] = d
			r.items = append(r.items, d)
		}
	}
	for c := range used {
		if !texts(CategoryText(c)) {
			problems = append(problems, "no text "+CategoryText(c))
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return nil, fmt.Errorf("setting registry: %s", strings.Join(problems, "; "))
	}
	rank := func(d Desc) (int, int) {
		return slices.Index([]Scope{Account, System}, d.Scope), slices.Index(categories[d.Scope], d.Category)
	}
	sort.SliceStable(r.items, func(i, j int) bool {
		a, b := r.items[i], r.items[j]
		as, ac := rank(a)
		bs, bc := rank(b)
		if as != bs {
			return as < bs
		}
		if ac != bc {
			return ac < bc
		}
		if a.Order != b.Order {
			return a.Order < b.Order
		}
		return a.Key < b.Key
	})
	return r, nil
}

// All returns every item in panel order.
func (r *Registry) All() []Desc { return slices.Clone(r.items) }

// Lookup finds an item by key.
func (r *Registry) Lookup(key string) (Desc, bool) { d, ok := r.byKey[Key(key)]; return d, ok }

// Of returns the item a module's code names (panics on a key no set
// declares: a programming error the start-up wiring check catches).
func (r *Registry) Of(k Key) Desc {
	d, ok := r.byKey[k]
	if !ok {
		panic("setting: undeclared key " + string(k))
	}
	return d
}

// Digest fingerprints a catalog: the sha256 of its canonical JSON.
func Digest(catalog any) string {
	b, _ := json.Marshal(catalog)
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// Policy is an administrator's constraint on a Account item.
type Policy struct {
	Lock      *string // the locked value (canonical JSON)
	Floor     *int64  // the lowest value in force
	UpdatedBy string
	UpdatedAt int64
}

// Effective resolves a Account item: the lock, else the account's value (or
// the default) raised to the floor.
func Effective(d Desc, value *string, p *Policy) (string, error) {
	if p != nil && p.Lock != nil {
		return *p.Lock, nil
	}
	v := d.Default
	if value != nil {
		v = *value
	}
	if p != nil && p.Floor != nil {
		n, err := IntValue(v)
		if err != nil {
			return "", err
		}
		if n < *p.Floor {
			return fmt.Sprint(*p.Floor), nil
		}
	}
	return v, nil
}

// Allowed checks an account may set a Account item to a canonical value under
// the policy: not while it is locked, not below the floor.
func Allowed(d Desc, value string, p *Policy) error {
	if p == nil {
		return nil
	}
	if p.Lock != nil {
		return fault.User(fault.Denied, "err.detail.setting.is_locked_to_by", map[string]string{"name": fmt.Sprint(d.Key), "value": fmt.Sprint(*p.Lock), "by": fmt.Sprint(p.UpdatedBy)}, "%s is locked to %s by %s", d.Key, *p.Lock, p.UpdatedBy)
	}
	if p.Floor != nil {
		n, err := IntValue(value)
		if err != nil {
			return err
		}
		if n < *p.Floor {
			return fault.User(fault.Denied, "err.detail.setting.is_below_the_floor_set", map[string]string{"name": fmt.Sprint(d.Key), "value": fmt.Sprint(value), "floor": fmt.Sprint(*p.Floor), "extra": fmt.Sprint(p.UpdatedBy)}, "%s: %s is below the floor %d %s set", d.Key, value, *p.Floor, p.UpdatedBy)
		}
	}
	return nil
}
