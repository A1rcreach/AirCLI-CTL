// Package discovery is the pure attribution of what lives in the service
// roots (domain/layout) and of the runtime objects the host sees: every
// entry of a root down to its service level, and every compose project
// and container, gets exactly one verdict by the first rule that holds.
//
// Directory rules, in order:
//
//	R1 ignored    the entry's name matches the root's ignore patterns
//	R2 home       the entry is a registered service's directory (home, group, name)
//	R3 covered    a service's declared paths or derived anchors cover it
//	              (one directory may be covered by several services: N:1);
//	              an anchor or path wider than the root's service level is
//	              refused (it would cover every service of the root)
//	R4 explained  an unclaimed runtime object's anchors cover it: the object
//	              is reported once, as pending, and the directory not again
//	R5 orphan     nothing covers it: a warning in a managed root,
//	              information in a watched one
//
// Entries above the service level are group directories (never
// services). Object rules:
//
//	R6 claimed    a service names the object, or the object is a member of
//	              a compose project a service names
//	R7 member     an unclaimed container of a compose project is not a unit
//	              of its own: the project is
//	R8 split      a member of the project is claimed alone: the project is
//	              neither split nor registered whole; it and its unclaimed
//	              members stay pending with the reason
//
// Anything else is pending: the unit discovery may register.
package discovery

import (
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Rule names the rule a verdict comes from.
type Rule string

// Rules.
const (
	RuleIgnored   Rule = "R1"
	RuleHome      Rule = "R2"
	RuleCovered   Rule = "R3"
	RuleExplained Rule = "R4"
	RuleOrphan    Rule = "R5"
	RuleClaimed   Rule = "R6"
	RuleMember    Rule = "R7"
	RuleSplit     Rule = "R8"
	RulePending   Rule = "pending"
	RuleGroup     Rule = "group"
)

// Severities of an orphan.
const (
	SevInfo = "info"
	SevWarn = "warning"
)

// Entry is one entry an item listing saw below a service root, at most
// the root's depth down.
type Entry struct {
	Root     string // the service root's name
	Rel      string // the path below the root ("grp/name")
	Path     string
	IsDir    bool
	UID, GID uint32
	Mode     uint32
}

// Depth is how many levels below its root the entry lies.
func (e Entry) Depth() int { return strings.Count(e.Rel, "/") + 1 }

// Object kinds.
const (
	ObjectProject   = "project"
	ObjectContainer = "container"
)

// Object is a runtime object the host sees: a compose project, or a
// container (Project names its project, "" = none).
type Object struct {
	Kind    string
	Name    string
	Project string
	// Anchors are the directories the object is anchored to: a project's
	// working directory, a container's bind sources.
	Anchors []string
}

// Key identifies the object: compose/<project> or container/<name>.
func (o Object) Key() string {
	if o.Kind == ObjectProject {
		return "compose/" + o.Name
	}
	return "container/" + o.Name
}

// Verdict is the attribution of one entry.
type Verdict struct {
	Entry
	Group    string // the group levels of the entry's path ("" = none)
	Name     string // the entry's last segment
	Rule     Rule
	Services []string // R2, R3: the services that cover it
	Object   string   // R4: the object key that explains it
	Severity string   // R5
}

// ObjectVerdict is the attribution of one runtime object.
type ObjectVerdict struct {
	Object
	Rule    Rule
	Service string // R6, R8: the claiming service
	Reason  string
}

// Input is everything Resolve attributes against.
type Input struct {
	Root     string // the install root
	Roots    []layout.ServiceRoot
	Entries  []Entry
	Services []machine.Service
	Objects  []Object
}

// Result is every entry's and every object's verdict.
type Result struct {
	Dirs    []Verdict
	Objects []ObjectVerdict
}

// Resolve attributes entries and objects; it is pure and total.
func Resolve(in Input) Result {
	objs := ResolveObjects(in.Objects, in.Services)
	roots := map[string]layout.ServiceRoot{}
	for _, r := range in.Roots {
		roots[r.Name] = r
	}
	homes := map[string]string{} // <home>/<group>/<name> → service
	for _, s := range in.Services {
		if s.HasDir() {
			homes[path.Join(s.Home, s.Group, s.Name)] = s.Name
		}
	}
	var pending []ObjectVerdict
	for _, o := range objs {
		if o.Rule == RulePending || o.Rule == RuleSplit || o.Rule == RuleMember {
			pending = append(pending, o)
		}
	}
	out := Result{Objects: objs}
	for _, e := range in.Entries {
		r, ok := roots[e.Root]
		if !ok {
			continue
		}
		v := Verdict{Entry: e, Name: path.Base(e.Rel)}
		if d := path.Dir(e.Rel); d != "." {
			v.Group = d
		}
		switch {
		case ignored(r, e.Rel):
			v.Rule = RuleIgnored
		case e.Depth() < r.Depth() && e.IsDir:
			v.Rule = RuleGroup
		default:
			v.Rule, v.Services, v.Object, v.Severity = attribute(r, e, homes, in.Services, pending)
		}
		out.Dirs = append(out.Dirs, v)
	}
	sort.Slice(out.Dirs, func(i, j int) bool { return out.Dirs[i].Path < out.Dirs[j].Path })
	return out
}

// ignored: any segment of the entry's path matches an ignore pattern.
func ignored(r layout.ServiceRoot, rel string) bool {
	for _, seg := range strings.Split(rel, "/") {
		if r.Ignored(seg) {
			return true
		}
	}
	return false
}

func attribute(r layout.ServiceRoot, e Entry, homes map[string]string, svcs []machine.Service, pending []ObjectVerdict) (Rule, []string, string, string) {
	if r.Mode == layout.RootManaged {
		if s, ok := homes[path.Join(r.Name, e.Rel)]; ok && e.Depth() == r.Depth() {
			return RuleHome, []string{s}, "", ""
		}
	}
	var by []string
	for _, s := range svcs {
		for _, p := range append(slices.Clone(s.Monitor.Paths), s.Monitor.Anchors...) {
			if Covers(r, p, e.Path) {
				by = append(by, s.Name)
				break
			}
		}
	}
	if len(by) > 0 {
		sort.Strings(by)
		return RuleCovered, slices.Compact(by), "", ""
	}
	for _, o := range pending {
		for _, a := range o.Anchors {
			if Covers(r, a, e.Path) {
				return RuleExplained, nil, o.Key(), ""
			}
		}
	}
	if r.Mode == layout.RootWatch {
		return RuleOrphan, nil, "", SevInfo
	}
	return RuleOrphan, nil, "", SevWarn
}

// Covers reports whether path or anchor a covers the entry at p of root
// r: a lies at or below p, or p below a, and a is no wider than the
// root's service level (an anchor at the root or a group directory
// would cover every service below it and is refused).
func Covers(r layout.ServiceRoot, a, p string) bool {
	a = path.Clean(a)
	if validate.Within(r.Path, a) {
		rel := strings.TrimPrefix(strings.TrimPrefix(a, r.Path), "/")
		if rel == "" || strings.Count(rel, "/")+1 < r.Depth() {
			return false
		}
	} else if validate.Within(a, r.Path) {
		return false // above the root
	}
	return validate.Within(a, p) || validate.Within(p, a)
}

// ResolveObjects applies the object rules R6–R8 (see the package doc).
func ResolveObjects(objs []Object, svcs []machine.Service) []ObjectVerdict {
	projectOwner := map[string]string{}   // project → service
	containerOwner := map[string]string{} // container → service
	for _, s := range svcs {
		if d := s.Ref.Docker; d != nil {
			if d.Project != "" {
				projectOwner[d.Project] = s.Name
			} else if d.Name != "" {
				containerOwner[d.Name] = s.Name
			}
		}
	}
	split := map[string]string{} // project → a member claimed alone ("name by service")
	for _, o := range objs {
		if o.Kind == ObjectContainer && o.Project != "" && containerOwner[o.Name] != "" && projectOwner[o.Project] == "" {
			if _, ok := split[o.Project]; !ok {
				split[o.Project] = o.Name + " is claimed by service " + containerOwner[o.Name]
			}
		}
	}
	out := make([]ObjectVerdict, 0, len(objs))
	for _, o := range objs {
		v := ObjectVerdict{Object: o, Rule: RulePending}
		switch {
		case o.Kind == ObjectProject && projectOwner[o.Name] != "":
			v.Rule, v.Service = RuleClaimed, projectOwner[o.Name]
		case o.Kind == ObjectContainer && containerOwner[o.Name] != "":
			v.Rule, v.Service = RuleClaimed, containerOwner[o.Name]
		case o.Kind == ObjectContainer && o.Project != "" && projectOwner[o.Project] != "":
			v.Rule, v.Service, v.Reason = RuleClaimed, projectOwner[o.Project], "member of compose project "+o.Project
		case o.Kind == ObjectProject && split[o.Name] != "":
			v.Rule, v.Reason = RuleSplit, "member "+split[o.Name]+": the project is not registered whole"
		case o.Kind == ObjectContainer && o.Project != "" && split[o.Project] != "":
			v.Rule, v.Reason = RuleSplit, "compose project "+o.Project+" is split (member "+split[o.Project]+"): adopt this container on its own"
		case o.Kind == ObjectContainer && o.Project != "":
			v.Rule, v.Reason = RuleMember, "part of compose project "+o.Project+", which is the unit"
		}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key() < out[j].Key() })
	return out
}
