// Package discovery is the pure core of automatic registration, a
// one-way pipeline of three stages:
//
//  1. discovery: each source (Source: what it lists, its cadence, its
//     stable window and ignore policy; Docker containers and compose
//     projects first) yields a Listing of candidates. Discovery is
//     platform-wide: it knows no service root.
//  2. resolution (Resolve, pure): the candidates of every listing are
//     deduplicated by key, judged by the exclusivity rules both planes
//     share (primitive/membership: R6 claimed, R7 member, R8 split),
//     mapped to the service roots their anchors lie in, filtered by the
//     source's policy and the admins' ignore list, and what is left is
//     unregistered: pending, registered automatically in mode auto once
//     stable, shown for an admin in mode suggest. It also plans the
//     refresh of claimed objects (a container recreated under its name
//     gets its new ID, anchors follow the object) and the removal of
//     automatic registrations whose object stayed gone past the grace.
//  3. storage: only the finals (Resolution.Finals: register, refresh,
//     collect and the bookkeeping) leave the pipeline; control/app/
//     discovery writes them.
//
// Nothing here does I/O.
//
// The registration unit: a container carrying compose labels belongs to
// its project, which is registered as one service named for the project;
// a container without them is registered alone, named for the container.
// A registration made here is origin registered with auto set: observed
// only (never started, stopped or corrected), behavior monitoring off.
package discovery

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/membership"
	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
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

// Policy is a source's policy (setting.catalog discovery.<source>.*):
// what it does with a pending object, how long an object must be seen
// before it is registered (its stable window), what it ignores and how
// long a registration's object may be gone.
type Policy struct {
	Mode           Mode
	StableSeconds  int64
	ExcludeNames   []string // glob patterns on the object's name
	IncludeStopped bool     // a stopped object may be registered (a finished job never is)
	GCGraceMinutes int64
}

// Defaults are the policy of a fresh install.
func Defaults() Policy {
	return Policy{Mode: ModeAuto, StableSeconds: 60, ExcludeNames: []string{}, IncludeStopped: true, GCGraceMinutes: 60}
}

// Source is one automatic registration source: its name, the runtime
// its objects live in, how often it is listed (seconds) and its policy.
type Source struct {
	Name    string
	Runtime string
	Cadence int64
	Policy  Policy
}

// DefaultCadence is how often a source is listed unless set (seconds).
const DefaultCadence = 30

// Due is whether a source listed last at last (unix seconds; 0 =
// never) is due at now.
func (s Source) Due(now, last int64) bool {
	return last == 0 || now-last >= max(s.Cadence, 1)
}

// Listing is what one source listed under its policy: whether it
// answered (only then is anything of its runtime judged gone) and its
// candidates.
type Listing struct {
	Source  string
	Runtime string
	Listed  bool
	Policy  Policy
	Objects []Object
}

// Root is a service root as resolution maps candidates to it.
type Root struct {
	Name, Path string
	Managed    bool
}

// Object kinds.
const (
	KindProject   = membership.Project
	KindContainer = membership.Container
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
		return runtimes.ComposeKey(o.Name)
	}
	return runtimes.ContainerKey(o.Name)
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
	Runtime   string // the runtime of its object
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

// Input is everything a resolution is made from: the listings of the
// sources (in order: a key two listings name is the first's), each
// under its source's policy. FirstSeen and Missing are the bookkeeping of
// earlier passes (object key → when first seen, service → when its
// object was first missed; unix seconds).
type Input struct {
	Now       int64
	Listings  []Listing
	Roots     []Root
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
	RuleClaimed = string(membership.Claimed)
	RuleMember  = string(membership.Member)
	RuleSplit   = string(membership.Split)
	RuleTaken   = "taken"
)

// Item is the verdict of one object.
type Item struct {
	Object
	Source   string   // the source that listed it
	Roots    []string // the service roots its anchors lie in
	Service  string   // the service it is, or would be, registered as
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
	Service     string
	Since       int64
	Collectable bool // discovery removes it once the grace passes (its source is not off; an automatic, unpinned registration)
	Collect     bool // past the grace: remove the record
}

// Resolution is what one pass found and decided.
type Resolution struct {
	Items      []Item
	Register   []Item // pending items to register now (mode auto, stable, name free)
	Refresh    []Refresh
	Gone       []Gone
	FirstSeen  map[string]int64
	Missing    map[string]int64
	Duplicates int // candidates a former listing already named
}

// Finals are what leaves the pipeline for storage: the registrations,
// refreshes and removals to write and the bookkeeping to keep.
type Finals struct {
	Register  []Item
	Refresh   []Refresh
	Collect   []Gone
	FirstSeen map[string]int64
	Missing   map[string]int64
}

// Finals are the resolution's finals.
func (r Resolution) Finals() Finals {
	f := Finals{FirstSeen: r.FirstSeen, Missing: r.Missing, Register: r.Register, Refresh: r.Refresh}
	for _, g := range r.Gone {
		if g.Collect {
			f.Collect = append(f.Collect, g)
		}
	}
	return f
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

// candidates deduplicates the listings' objects by key (the first
// listing that names one wins: source is its index) and says which
// runtimes were listed.
func candidates(ls []Listing) (objs []Object, source map[string]int, listed map[string]bool, dup int) {
	source, listed = map[string]int{}, map[string]bool{}
	for i, l := range ls {
		listed[l.Runtime] = listed[l.Runtime] || l.Listed
		for _, o := range l.Objects {
			if _, seen := source[o.Key()]; seen {
				dup++
				continue
			}
			source[o.Key()] = i
			objs = append(objs, o)
		}
	}
	return objs, source, listed, dup
}

// rootsOf are the service roots an object's anchors lie in.
func rootsOf(o Object, roots []Root) []string {
	out := []string{}
	for _, r := range roots {
		if slices.ContainsFunc(o.Anchors(), func(a string) bool { return validate.Within(r.Path, a) }) {
			out = append(out, r.Name)
		}
	}
	return out
}

// policyOf is the policy of the listing of source name.
func policyOf(ls []Listing, name string) Policy {
	for _, l := range ls {
		if l.Source == name {
			return l.Policy
		}
	}
	return Policy{Mode: ModeOff}
}

// runtimePolicy is the policy of the first listing of runtime rt (the
// one that judges its claims).
func runtimePolicy(ls []Listing, rt string) Policy {
	for _, l := range ls {
		if l.Runtime == rt {
			return l.Policy
		}
	}
	return Policy{Mode: ModeOff}
}

// Resolve is the resolution stage (see the package doc).
func Resolve(in Input) Resolution {
	objs, source, listed, dup := candidates(in.Listings)
	p := Resolution{FirstSeen: map[string]int64{}, Missing: map[string]int64{}, Duplicates: dup}
	own := membership.Owners{Projects: map[string]string{}, Containers: map[string]string{}}
	claim := map[string]Claim{}
	for _, c := range in.Claims {
		claim[c.Service] = c
		switch {
		case c.Project != "":
			own.Projects[c.Project] = c.Service
		case c.Container != "":
			own.Containers[c.Container] = c.Service
		}
	}
	ms := make([]membership.Object, len(objs))
	for i, o := range objs {
		ms[i] = membership.Object{Kind: o.Kind, Name: o.Name, Project: o.Project, Oneoff: o.Oneoff}
	}
	verdicts := membership.Judge(ms, own)
	present := map[string]bool{} // services whose object is present
	taken := map[string]bool{}
	for _, n := range in.Names {
		taken[n] = true
	}
	ignored := map[string]bool{}
	for _, k := range in.Ignored {
		ignored[k] = true
	}
	for i, o := range objs {
		key := o.Key()
		seen := in.FirstSeen[key]
		if seen == 0 {
			seen = in.Now
		}
		p.FirstSeen[key] = seen
		v := verdicts[i]
		from := in.Listings[source[key]]
		pol := from.Policy
		it := Item{Object: o, Source: from.Source, Roots: rootsOf(o, in.Roots)}
		switch v.Rule {
		case membership.Claimed:
			if v.ViaProject {
				continue // R7: covered by its claimed project, not an item of its own
			}
			it.Outcome, it.Rule, it.Service = OutcomeRegistered, RuleClaimed, v.Service
			present[v.Service] = true
			if pol.Mode != ModeOff {
				p.refresh(claim[v.Service], o)
			}
		case membership.Split:
			it.Outcome, it.Rule, it.Reason = OutcomeSkipped, RuleSplit, v.Reason
		case membership.Member:
			continue // R7: its project is the unit
		default:
			it.Service = ServiceName(o.Name)
			it.Outcome, it.Reason = OutcomePending, ""
			if ignored[key] {
				it.Outcome, it.Reason = OutcomeIgnored, "an admin keeps discovery off it"
			} else if why := Excluded(o, pol); why != "" {
				it.Outcome, it.Reason = OutcomeSkipped, why
			}
			if it.Outcome == OutcomePending {
				stable := pol.StableSeconds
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
			it.Outcome, it.Rule, it.Reason = OutcomeSkipped, RuleTaken, "service name "+it.Service+" is taken by another service: adopt or register it under another name"
		case policyOf(in.Listings, it.Source).Mode == ModeAuto && it.StableAt == 0:
			taken[it.Service] = true
			p.Register = append(p.Register, *it)
		}
	}
	// claims whose object is gone (judged only when its runtime was listed)
	for _, c := range in.Claims {
		if c.Project == "" && c.Container == "" || c.Origin == "managed" {
			continue // a managed container exists from its install on: not discovery's to judge
		}
		if present[c.Service] || !listed[c.Runtime] {
			if !listed[c.Runtime] {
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
		pol := runtimePolicy(in.Listings, c.Runtime)
		g := Gone{Service: c.Service, Since: since, Collectable: pol.Mode != ModeOff && c.Collectable()}
		g.Collect = g.Collectable && in.Now-since >= pol.GCGraceMinutes*60
		p.Gone = append(p.Gone, g)
	}
	return p
}

// refresh plans bringing c up to its object o (not a managed container:
// AirCreach created it and its install keeps its ID).
func (p *Resolution) refresh(c Claim, o Object) {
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
func Excluded(o Object, s Policy) string {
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
	k, n, ok := runtimes.ParseDockerKey(key)
	switch {
	case ok && k == runtimes.DockerCompose:
		return KindProject, n, validate.ComposeProject(n)
	case ok:
		return KindContainer, n, validate.ContainerName(n)
	}
	return "", "", fault.User(fault.Invalid, "err.detail.service.invalid_object_compose_project_container_name", map[string]string{"object": fmt.Sprint(key)}, "invalid object %q (compose/<project> or container/<name>)", key)
}
