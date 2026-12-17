// Package discovery is the pure planner of Docker discovery: from what
// the engine lists (compose projects and containers) and the service
// records, it decides per object whether it is registered (R6), not a
// unit of its own (R7: a member of a project), a project left alone
// because a member is claimed alone (R8), skipped for a stated reason,
// ignored by an admin, or pending (registered automatically in mode auto
// once stable; shown for an admin in mode suggest). It also plans the
// refresh of claimed objects (a container recreated under its name gets
// its new ID, anchors follow the object) and the removal of automatic
// registrations whose object stayed gone past the grace. Nothing here
// does I/O; control/app/discovery runs the plan.
//
// The registration unit: a container carrying compose labels belongs to
// its project, which is registered as one service named for the project;
// a container without them is registered alone, named for the container.
// A registration made here is origin registered with auto set: observed
// only (never started, stopped or corrected), behavior monitoring off.
package discovery

import (
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Mode is what discovery does with a pending object.
type Mode string

// Modes.
const (
	ModeAuto    Mode = "auto"    // register it once stable
	ModeSuggest Mode = "suggest" // list it for an admin to register or adopt
	ModeOff     Mode = "off"     // nothing automatic (no registration, no removal)
)

// Modes lists the modes.
var Modes = []string{string(ModeAuto), string(ModeSuggest), string(ModeOff)}

// Settings are discovery's settings (setting.catalog discovery.docker.*).
type Settings struct {
	Mode           Mode
	StableSeconds  int64
	ExcludeNames   []string // glob patterns on the object's name
	IncludeStopped bool     // a stopped object may be registered (a finished job never is)
	GCGraceMinutes int64
}

// Defaults are the settings of a fresh install.
func Defaults() Settings {
	return Settings{Mode: ModeAuto, StableSeconds: 60, ExcludeNames: []string{}, IncludeStopped: true, GCGraceMinutes: 60}
}

// Object kinds.
const (
	KindProject   = "project"
	KindContainer = "container"
)

// Object is one compose project or container as the engine lists it.
type Object struct {
	Kind        string
	Name        string // the project's or container's name
	ID          string // a container's current ID
	Project     string // a container's compose project ("" = none)
	Image       string
	Status      string
	ExitCode    int
	Restart     string
	AutoRemove  bool
	Oneoff      bool
	Created     int64
	Labels      map[string]string
	WorkingDir  string
	ConfigFiles []string
	Members     []Member // a project's containers
	Binds       []string
}

// Member is one container of a compose project.
type Member struct {
	Name, ID, Status string
	ExitCode         int
	Restart          string
}

// Key identifies the object: compose/<project> or container/<name>.
func (o Object) Key() string {
	if o.Kind == KindProject {
		return "compose/" + o.Name
	}
	return "container/" + o.Name
}

// Anchors are the directories the object is anchored to: a project's
// working directory and its members' bind sources, a container's bind
// sources (clean absolute paths, sorted, each once; never the root,
// which would explain everything). control/app/service's Adopter
// derives the same from the same listing.
func (o Object) Anchors() []string {
	in := slices.Clone(o.Binds)
	if o.Kind == KindProject {
		in = append(in, o.WorkingDir)
	}
	out := []string{}
	for _, p := range in {
		if strings.HasPrefix(p, "/") && path.Clean(p) != "/" {
			out = append(out, path.Clean(p))
		}
	}
	sort.Strings(out)
	return slices.Compact(out)
}

// Claim is what one service record says about the objects it names.
type Claim struct {
	Service   string
	Origin    string // managed|adopted|registered
	Project   string // a compose project service's project
	Container string // a container service's container
	ID        string // the container ID the record holds
	Anchors   []string
	Auto      bool
	Pinned    bool
}

// Collectable: an automatic registration nobody took over.
func (c Claim) Collectable() bool { return c.Auto && !c.Pinned && c.Origin == "registered" }

// Input is everything a plan is made from. FirstSeen and Missing are the
// bookkeeping of earlier passes (object key → when first seen, service →
// when its object was first missed; unix seconds).
type Input struct {
	Now       int64
	Settings  Settings
	Listed    bool // the engine answered: only then is anything judged gone
	Objects   []Object
	Claims    []Claim
	Ignored   []string // object keys an admin keeps discovery off
	Names     []string // every service name in use
	FirstSeen map[string]int64
	Missing   map[string]int64
}

// Outcomes.
const (
	OutcomeRegistered = "registered"
	OutcomePending    = "pending"
	OutcomeSkipped    = "skipped"
	OutcomeIgnored    = "ignored"
)

// Rules (the object rules of the attribution).
const (
	RuleClaimed = "R6"
	RuleMember  = "R7"
	RuleSplit   = "R8"
)

// Item is the verdict of one object.
type Item struct {
	Object
	Service  string // the service it is, or would be, registered as
	Outcome  string
	Rule     string
	Reason   string
	StableAt int64 // when it may be registered (0 = now)
}

// Refresh brings a claim up to its object: its current container ID and
// anchors.
type Refresh struct {
	Service string
	ID      string // "" = unchanged
	Anchors []string
}

// Gone is a claim whose object is missing.
type Gone struct {
	Service string
	Since   int64
	Collect bool // past the grace: remove the record
}

// Plan is what one pass does.
type Plan struct {
	Items     []Item
	Register  []Item // pending items to register now (mode auto, stable, name free)
	Refresh   []Refresh
	Gone      []Gone
	FirstSeen map[string]int64
	Missing   map[string]int64
}

var nameInvalid = regexp.MustCompile(`[^a-z0-9-]+`)

// ServiceName is the service name an object registers as: its name
// lowercased, every run of other characters a '-', trimmed to a valid
// service name ("" when nothing valid is left).
func ServiceName(name string) string {
	n := nameInvalid.ReplaceAllString(strings.ToLower(name), "-")
	n = strings.Trim(n, "-")
	if len(n) > 63 {
		n = strings.TrimRight(n[:63], "-")
	}
	if validate.ServiceName(n) != nil {
		return ""
	}
	return n
}

// Make plans one pass (see the package doc).
func Make(in Input) Plan {
	p := Plan{FirstSeen: map[string]int64{}, Missing: map[string]int64{}}
	projectOwner, containerOwner := map[string]Claim{}, map[string]Claim{}
	for _, c := range in.Claims {
		switch {
		case c.Project != "":
			projectOwner[c.Project] = c
		case c.Container != "":
			containerOwner[c.Container] = c
		}
	}
	present := map[string]bool{} // services whose object is present
	split := map[string]string{}
	for _, o := range in.Objects {
		if o.Kind == KindContainer && o.Project != "" && !o.Oneoff {
			if c, ok := containerOwner[o.Name]; ok {
				if _, claimed := projectOwner[o.Project]; !claimed {
					if _, seen := split[o.Project]; !seen {
						split[o.Project] = o.Name + " is claimed by service " + c.Service
					}
				}
			}
		}
	}
	taken := map[string]bool{}
	for _, n := range in.Names {
		taken[n] = true
	}
	ignored := map[string]bool{}
	for _, k := range in.Ignored {
		ignored[k] = true
	}
	stable := in.Settings.StableSeconds
	for _, o := range in.Objects {
		key := o.Key()
		seen := in.FirstSeen[key]
		if seen == 0 {
			seen = in.Now
		}
		p.FirstSeen[key] = seen
		it := Item{Object: o}
		switch {
		case o.Kind == KindProject && projectOwner[o.Name].Service != "":
			c := projectOwner[o.Name]
			it.Outcome, it.Rule, it.Service = OutcomeRegistered, RuleClaimed, c.Service
			present[c.Service] = true
			p.refresh(c, o)
		case o.Kind == KindContainer && containerOwner[o.Name].Service != "":
			c := containerOwner[o.Name]
			it.Outcome, it.Rule, it.Service = OutcomeRegistered, RuleClaimed, c.Service
			present[c.Service] = true
			p.refresh(c, o)
		case o.Kind == KindContainer && o.Project != "" && !o.Oneoff && projectOwner[o.Project].Service != "":
			continue // R7: covered by its claimed project, not an item of its own
		case o.Kind == KindProject && split[o.Name] != "":
			it.Outcome, it.Rule, it.Reason = OutcomeSkipped, RuleSplit, "member "+split[o.Name]+": the project is neither split nor registered whole; adopt its other containers on their own if needed"
		case o.Kind == KindContainer && o.Project != "" && !o.Oneoff && split[o.Project] != "":
			it.Outcome, it.Rule, it.Reason = OutcomeSkipped, RuleSplit, "compose project "+o.Project+" is split (member "+split[o.Project]+"): adopt this container on its own if needed"
		case o.Kind == KindContainer && o.Project != "" && !o.Oneoff:
			continue // R7: its project is the unit
		default:
			it.Service = ServiceName(o.Name)
			it.Outcome, it.Reason = OutcomePending, ""
			if ignored[key] {
				it.Outcome, it.Reason = OutcomeIgnored, "an admin keeps discovery off it"
			} else if why := Excluded(o, in.Settings); why != "" {
				it.Outcome, it.Reason = OutcomeSkipped, why
			}
			if it.Outcome == OutcomePending {
				since := seen
				if o.Created > 0 && o.Created < since {
					since = o.Created
				}
				if since+stable > in.Now {
					it.StableAt = since + stable
				}
			}
		}
		p.Items = append(p.Items, it)
	}
	// register the stable pending items whose name is free, in key order
	sort.Slice(p.Items, func(i, j int) bool { return p.Items[i].Key() < p.Items[j].Key() })
	for i := range p.Items {
		it := &p.Items[i]
		if it.Outcome != OutcomePending {
			continue
		}
		switch {
		case it.Service == "":
			it.Outcome, it.Reason = OutcomeSkipped, "its name "+it.Name+" makes no valid service name"
		case strings.HasPrefix(it.Service, "airctl"):
			it.Outcome, it.Reason = OutcomeSkipped, "service names starting with airctl are reserved"
		case taken[it.Service]:
			it.Outcome, it.Reason = OutcomeSkipped, "service name "+it.Service+" is taken by another service: adopt or register it under another name"
		case in.Settings.Mode == ModeAuto && it.StableAt == 0:
			taken[it.Service] = true
			p.Register = append(p.Register, *it)
		}
	}
	// claims whose object is gone (judged only when the engine answered)
	for _, c := range in.Claims {
		if c.Project == "" && c.Container == "" || c.Origin == "managed" {
			continue // a managed container exists from its install on: not discovery's to judge
		}
		if present[c.Service] || !in.Listed {
			if !in.Listed {
				if t, ok := in.Missing[c.Service]; ok {
					p.Missing[c.Service] = t
				}
			}
			continue
		}
		since := in.Missing[c.Service]
		if since == 0 {
			since = in.Now
		}
		p.Missing[c.Service] = since
		g := Gone{Service: c.Service, Since: since}
		g.Collect = in.Settings.Mode != ModeOff && c.Collectable() && in.Now-since >= in.Settings.GCGraceMinutes*60
		p.Gone = append(p.Gone, g)
	}
	return p
}

// refresh plans bringing c up to its object o (not a managed container:
// AirCreach created it and its install keeps its ID).
func (p *Plan) refresh(c Claim, o Object) {
	if c.Origin == "managed" {
		return
	}
	r := Refresh{Service: c.Service, Anchors: o.Anchors()}
	if o.Kind == KindContainer && o.ID != "" && o.ID != c.ID {
		r.ID = o.ID
	}
	if r.ID != "" || !slices.Equal(r.Anchors, c.Anchors) {
		p.Refresh = append(p.Refresh, r)
	}
}

// Excluded says why discovery leaves an unclaimed object alone ("" =
// it does not): an AirCreach marker, a one-off or self-removing
// container, one an orchestrator or a tool keeps, one never started, a
// finished job, a stopped object when stopped ones are excluded, or a
// name the settings exclude.
func Excluded(o Object, s Settings) string {
	l := o.Labels
	has := func(prefixes ...string) bool {
		for k := range l {
			for _, p := range prefixes {
				if k == p || strings.HasSuffix(p, ".") && strings.HasPrefix(k, p) {
					return true
				}
			}
		}
		return false
	}
	switch {
	case l["aircreach.ignore"] == "true":
		return "label aircreach.ignore=true"
	case l["airctl.service"] != "":
		return "created by AirCreach for service " + l["airctl.service"]
	case o.Oneoff:
		return "a one-off run (compose run)"
	case o.AutoRemove:
		return "removes itself when it stops (--rm)"
	case has("com.docker.swarm.", "com.docker.stack.namespace"):
		return "kept by Docker Swarm"
	case has("io.kubernetes.", "annotation.io.kubernetes."):
		return "kept by Kubernetes"
	case has("com.docker.buildx.") || strings.HasPrefix(o.Name, "buildx_buildkit_") || strings.HasPrefix(o.Image, "moby/buildkit"):
		return "a BuildKit builder"
	case has("org.testcontainers") || strings.HasPrefix(o.Image, "testcontainers/"):
		return "a Testcontainers container"
	case has("devcontainer.", "dev.containers."):
		return "a dev container"
	}
	for _, pat := range s.ExcludeNames {
		if ok, _ := path.Match(pat, o.Name); ok {
			return "excluded by discovery.docker.exclude_names (" + pat + ")"
		}
	}
	switch o.Kind {
	case KindProject:
		created, finished, running := true, true, false
		for _, m := range o.Members {
			created = created && m.Status == "created"
			finished = finished && m.Status == "exited" && m.ExitCode == 0 && (m.Restart == "no" || m.Restart == "")
			running = running || m.Status == "running" || m.Status == "restarting" || m.Status == "paused"
		}
		switch {
		case len(o.Members) == 0:
			return "no container of the project is left"
		case created:
			return "created, never started"
		case finished:
			return "every container exited normally (exit 0, restart no): a finished job"
		case !running && !s.IncludeStopped:
			return "stopped (discovery.docker.include_stopped is off)"
		}
	default:
		switch {
		case o.Status == "created":
			return "created, never started"
		case o.Status == "exited" && o.ExitCode == 0 && (o.Restart == "no" || o.Restart == ""):
			return "exited normally (exit 0, restart no): a finished job"
		case o.Status != "running" && o.Status != "restarting" && o.Status != "paused" && !s.IncludeStopped:
			return "stopped (discovery.docker.include_stopped is off)"
		}
	}
	return ""
}

// ParseKey splits an object key into its kind and name, validated.
func ParseKey(key string) (kind, name string, err error) {
	k, n, ok := strings.Cut(key, "/")
	switch {
	case ok && k == "compose":
		return KindProject, n, validate.ComposeProject(n)
	case ok && k == "container":
		return KindContainer, n, validate.ContainerName(n)
	}
	return "", "", fault.New(fault.Invalid, "invalid object %q (compose/<project> or container/<name>)", key)
}
