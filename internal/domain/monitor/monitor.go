// Package monitor is the pure model of the root monitor: it turns the
// attribution of the service roots (domain/discovery) into items, decides
// which observed paths are external dependencies of an item, turns
// observations into deduplicated findings, and judges a post-deploy health
// check. It reports only; nothing here (or in app/monitor) ever changes the
// host.
package monitor

import (
	"fmt"
	"maps"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/discovery"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Category is the column an item belongs to.
type Category string

const (
	Service      Category = "service"      // a service's directory or covered by its paths/anchors (R2, R3)
	Explained    Category = "explained"    // an unclaimed runtime object explains it (R4): reported once, as that object
	Unregistered Category = "unregistered" // nothing covers it (R5)
	Group        Category = "group"        // a group directory of a {group}/… root (never a service)
	Ignored      Category = "ignored"      // matches the root's ignore patterns (R1)
)

// Item is one entry of a service root down to its service level, with
// its attribution.
type Item struct {
	Path     string
	Root     string // the service root's name
	Group    string // its group levels ("" = none)
	Name     string
	Category Category
	Rule     string   // the discovery rule that decided it (R1…R5, group)
	Services []string // the services covering it (R2, R3)
	Object   string   // the runtime object explaining it (R4)
	Severity string   // an unregistered item's: warning (managed root) or info (watched root)
	// Truncated is set when a deep walk of the item hit a limit: findings
	// below it may be missing, so the item's earlier ones are kept.
	Truncated bool
	UID, GID  uint32
	Mode      uint32 // permission bits (07777)
	IsDir     bool
}

// Service is the first service covering the item ("" = none).
func (it Item) Service() string {
	if len(it.Services) == 0 {
		return ""
	}
	return it.Services[0]
}

// Items are the directory verdicts as items.
func Items(vs []discovery.Verdict) []Item {
	out := make([]Item, 0, len(vs))
	for _, v := range vs {
		it := Item{Path: v.Path, Root: v.Root, Group: v.Group, Name: v.Name, Rule: string(v.Rule), Services: v.Services,
			Object: v.Object, Severity: v.Severity, UID: v.UID, GID: v.GID, Mode: v.Mode, IsDir: v.IsDir}
		switch v.Rule {
		case discovery.RuleHome, discovery.RuleCovered:
			it.Category = Service
		case discovery.RuleExplained:
			it.Category = Explained
		case discovery.RuleOrphan:
			it.Category = Unregistered
		case discovery.RuleGroup:
			it.Category = Group
		default:
			it.Category = Ignored
		}
		out = append(out, it)
	}
	return out
}

// EntryType is the type of a scanned filesystem entry.
type EntryType string

const (
	TypeDir   EntryType = "dir"
	TypeFile  EntryType = "file"
	TypeLink  EntryType = "link"
	TypeOther EntryType = "other"
)

// Entry is one filesystem entry seen by a deep walk (never its content).
type Entry struct {
	Path       string
	Type       EntryType
	UID, GID   uint32
	Mode       uint32 // permission bits (07777)
	LinkTarget string // symlinks only; never resolved
}

// DepSource is where an external dependency was observed.
type DepSource string

const (
	FromExe     DepSource = "process.exe"
	FromCwd     DepSource = "process.cwd"
	FromFD      DepSource = "process.fd"
	FromRuntime DepSource = "runtime.mount" // a runtime object's mount (spi.PathReporter)
	FromSpec    DepSource = "spec"
)

// ObservedPath is a path some observation attributes to an item.
type ObservedPath struct {
	Path   string
	Source DepSource
	Detail string // "ExecStart", "fd 7", "bind /var/lib/x"; never content
}

// ExternalDep is an observed path outside the item's directory.
type ExternalDep struct {
	Item     string
	Path     string
	Source   DepSource
	Detail   string
	Declared bool // listed in the owning spec's Monitor.ExternalDeps
}

// FindingKind names a kind of finding.
type FindingKind string

const (
	KindUnregistered  FindingKind = "unregistered"
	KindLayout        FindingKind = "layout"
	KindStrayListener FindingKind = "stray_listener"
	KindExternalDep   FindingKind = "external_dep"
	KindSymlinkEscape FindingKind = "symlink_escape"
	KindWorldWritable FindingKind = "world_writable"
	KindOwnerMismatch FindingKind = "owner_mismatch"
	KindPathMissing   FindingKind = "path_missing"
	KindExternalUnit  FindingKind = "external_unit"
)

// Severities of findings.
const (
	SevInfo = "info"
	SevWarn = "warning"
)

// Finding is one reportable observation; Key deduplicates it over scans.
// Subject is the finding's stable identity (a path, a unit, a service
// path pair); Detail is text for people and may change between scans
// without making the finding new.
type Finding struct {
	Kind     FindingKind
	Subject  string
	Detail   string
	Severity string
	Declared bool
	Key      string
}

func newFinding(k FindingKind, subject, detail, sev string) Finding {
	f := Finding{Kind: k, Subject: subject, Detail: detail, Severity: sev}
	f.Key = Key(k, subject)
	return f
}

// Key is the deduplication key: sha256(kind|subject). The detail is not
// part of it: rewording or a changing count never opens a new finding.
func Key(k FindingKind, subject string) string {
	return sha256hex.Sum([]byte(string(k) + "|" + subject))
}

// Own is AirCreach's one own top-level directory (layout.OwnName).
const Own = layout.OwnName

// OwnPath reports whether p lies in AirCreach's own directory below root:
// its binaries, configuration, managed programs, data, secrets, backups
// and scratch files. The monitor never reports it, nor a unit or process
// that runs from it (AirCreach's own units and its control service's
// listeners).
func OwnPath(p, root string) bool {
	return validate.Within(path.Join(root, Own), p)
}

// Covering returns the registered service whose directory, declared
// paths or derived anchors cover p ("" when none).
func Covering(p string, services []machine.Service, roots layout.Catalog) string {
	for _, r := range services {
		if d := r.Dir(roots); d != "" && validate.Within(d, p) {
			return r.Name
		}
		for _, mp := range append(append([]string{}, r.Monitor.Paths...), r.Monitor.Anchors...) {
			if validate.Within(mp, p) {
				return r.Name
			}
		}
	}
	return ""
}

// MaxLayoutNames bounds the names a layout finding lists.
const MaxLayoutNames = 16

// LayoutFinding is the one hint about the install root itself: entries
// directly under it that are neither AirCreach's own directory, nor a
// service root or a directory on the way to one, nor ignored by the
// install root's own rule (layout.TopIgnore: independent of any service
// root's patterns). They are not services and are never reported one by
// one; nil when there are none.
func LayoutFinding(root string, top []string, roots layout.Catalog) []Finding {
	rs := roots.Roots()
	var stray []string
	for _, p := range top {
		name := path.Base(p)
		if name == Own || layout.TopIgnored(name) || slices.ContainsFunc(rs, func(r layout.ServiceRoot) bool { return validate.Within(p, r.Path) }) {
			continue
		}
		stray = append(stray, name)
	}
	if len(stray) == 0 {
		return nil
	}
	sort.Strings(stray)
	more := ""
	if len(stray) > MaxLayoutNames {
		more = fmt.Sprintf(" and %d more", len(stray)-MaxLayoutNames)
		stray = stray[:MaxLayoutNames]
	}
	return []Finding{newFinding(KindLayout, root, fmt.Sprintf("entries outside any service root: %s%s", strings.Join(stray, ", "), more), SevInfo)}
}

// SystemAllow are paths no item is ever reported for depending on.
var SystemAllow = []string{"/usr", "/lib", "/lib32", "/lib64", "/libx32", "/bin", "/sbin",
	"/etc/ssl", "/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d", "/etc/localtime",
	"/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf", "/etc/passwd", "/etc/group",
	"/etc/os-release", "/etc/mime.types", "/etc/ca-certificates", "/proc", "/sys", "/dev",
	"/run/systemd", "/run/credentials", "/tmp", "/var/tmp", "/memfd:", "socket:", "pipe:", "anon_inode:"}

func allowed(p string) bool {
	if !strings.HasPrefix(p, "/") {
		return true // pseudo targets (socket:[…], pipe:[…], anon_inode:…)
	}
	for _, a := range SystemAllow {
		if validate.Within(a, p) || strings.HasPrefix(p, a) && strings.HasSuffix(a, ":") {
			return true
		}
	}
	return strings.HasSuffix(p, " (deleted)")
}

// ExternalDeps decides which observed paths are external to an item: not
// below its directory, not below the owning spec's declared paths, not in
// AirCreach's own directories below root (OwnPath). Declared marks paths
// below Monitor.ExternalDeps.
func ExternalDeps(item Item, observed []ObservedPath, spec *machine.Service, root string) []ExternalDep {
	seen := map[string]bool{}
	var out []ExternalDep
	for _, o := range observed {
		p := path.Clean(o.Path)
		if !strings.HasPrefix(o.Path, "/") {
			continue
		}
		if item.Path != "" && validate.Within(item.Path, p) || allowed(p) || OwnPath(p, root) {
			continue
		}
		d := ExternalDep{Item: item.Path, Path: p, Source: o.Source, Detail: o.Detail}
		if spec != nil {
			own := false
			// anchors attribute directories to a service (Covering) but
			// never excuse a dependency: a bind of a container is still
			// reported until it is declared
			for _, mp := range spec.Monitor.Paths {
				own = own || validate.Within(mp, p)
			}
			if own {
				continue
			}
			for _, ed := range spec.Monitor.ExternalDeps {
				d.Declared = d.Declared || validate.Within(ed, p)
			}
		}
		k := string(d.Source) + "|" + d.Path
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Source < out[j].Source
	})
	return out
}

// LinkTarget resolves a symlink's target lexically (never on disk).
func LinkTarget(e Entry) string {
	if path.IsAbs(e.LinkTarget) {
		return path.Clean(e.LinkTarget)
	}
	return path.Join(path.Dir(e.Path), e.LinkTarget)
}

// EntryFindings are the findings of one deep-walk entry of an item:
// symlinks leaving the item, world-writable entries (sticky dirs and
// symlinks excepted).
func EntryFindings(item Item, e Entry) []Finding {
	var out []Finding
	switch {
	case e.Type == TypeLink:
		if t := LinkTarget(e); !validate.Within(item.Path, t) {
			out = append(out, newFinding(KindSymlinkEscape, e.Path, "-> "+t, SevWarn))
		}
	case e.Mode&0o002 != 0 && !(e.Type == TypeDir && e.Mode&0o1000 != 0):
		out = append(out, newFinding(KindWorldWritable, e.Path, fmt.Sprintf("mode %04o", e.Mode), SevWarn))
	}
	return out
}

// UnregisteredFindings reports every unregistered item at its severity
// (a warning in a managed root, information in a watched one).
func UnregisteredFindings(items []Item) []Finding {
	var out []Finding
	for _, it := range items {
		if it.Category == Unregistered {
			what := "file"
			if it.IsDir {
				what = "directory"
			}
			out = append(out, newFinding(KindUnregistered, it.Path, what+" in service root "+it.Root+" not covered by any service", it.Severity))
		}
	}
	return out
}

// DepFindings reports external dependencies; declared ones are info. The
// subject is the item and the dependency (one finding per pair).
func DepFindings(deps []ExternalDep) []Finding {
	var out []Finding
	for _, d := range deps {
		sev := SevWarn
		if d.Declared {
			sev = SevInfo
		}
		f := newFinding(KindExternalDep, d.Item+" -> "+d.Path, fmt.Sprintf("%s depends on %s via %s", d.Item, d.Path, d.Source), sev)
		f.Declared = d.Declared
		out = append(out, f)
	}
	return out
}

// UnitRef is the part of a systemd unit the monitor looks at.
type UnitRef struct {
	Name         string
	FragmentPath string
	WorkingDir   string
	ExecStart    []string
}

// UnitFindings reports units that point into the root while no service
// record claims them. Paths in AirCreach's own directories do not count:
// its own units (host agent, control service) run its binary from there.
func UnitFindings(units []UnitRef, services []machine.Service, root string) []Finding {
	claimed := map[string]bool{}
	for _, r := range services {
		if n := r.Ref.Unit(); n != "" {
			claimed[n] = true
		}
	}
	var out []Finding
	for _, u := range units {
		if claimed[u.Name] {
			continue
		}
		var hit []string
		for _, p := range append([]string{u.FragmentPath, u.WorkingDir}, firstArg(u.ExecStart)...) {
			if p != "" && validate.Within(root, p) && !OwnPath(p, root) {
				hit = append(hit, p)
			}
		}
		if len(hit) > 0 {
			out = append(out, newFinding(KindExternalUnit, u.Name, "points into "+strings.Join(hit, ", "), SevWarn))
		}
	}
	return out
}

func firstArg(argv []string) []string {
	if len(argv) == 0 {
		return nil
	}
	return argv[:1]
}

// StrayListener is a listening process running from below the root.
type StrayListener struct {
	Port int
	Path string // its exe or cwd below the root
}

// ListenerFindings reports listening processes below the root that no
// service record covers and that do not run from AirCreach's own
// directories (its control service and the gateway it supervises); the
// pid is left out of the key: it changes.
func ListenerFindings(ls []StrayListener, services []machine.Service, root string, roots layout.Catalog) []Finding {
	ports := map[string][]int{}
	for _, l := range ls {
		if !OwnPath(l.Path, root) && Covering(l.Path, services, roots) == "" && !slices.Contains(ports[l.Path], l.Port) {
			ports[l.Path] = append(ports[l.Path], l.Port)
		}
	}
	var out []Finding
	for _, p := range slices.Sorted(maps.Keys(ports)) {
		ps := ports[p]
		slices.Sort(ps)
		txt := make([]string, len(ps))
		for i, n := range ps {
			txt[i] = fmt.Sprint(n)
		}
		out = append(out, newFinding(KindStrayListener, p, "process listening on port "+strings.Join(txt, ", "), SevWarn))
	}
	return out
}

// PathState is an observed Monitor.Paths entry.
type PathState struct {
	Path     string
	Exists   bool
	UID, GID uint32
}

// PathFindings reports declared paths that are missing, or not owned by
// the service's run identity. wantUID/wantGID use -1 for "not configured"
// (skip that check) and 0.. for an explicit identity including root (0).
// The subject is the service and the path (one finding per pair and kind).
func PathFindings(svc string, ps []PathState, wantUID, wantGID int64) []Finding {
	var out []Finding
	for _, p := range ps {
		subject := svc + " -> " + p.Path
		if !p.Exists {
			out = append(out, newFinding(KindPathMissing, subject, p.Path+" does not exist", SevWarn))
			continue
		}
		var why []string
		if wantUID >= 0 && uint32(wantUID) != p.UID {
			why = append(why, fmt.Sprintf("owned by uid %d, service runs as %d", p.UID, wantUID))
		}
		if wantGID >= 0 && uint32(wantGID) != p.GID {
			why = append(why, fmt.Sprintf("group gid %d, service runs as %d", p.GID, wantGID))
		}
		if len(why) > 0 {
			out = append(out, newFinding(KindOwnerMismatch, subject, p.Path+" "+strings.Join(why, "; "), SevWarn))
		}
	}
	return out
}

// Dedupe keeps the first finding of each key.
func Dedupe(fs []Finding) []Finding {
	seen := map[string]bool{}
	out := fs[:0:0]
	for _, f := range fs {
		if !seen[f.Key] {
			seen[f.Key] = true
			out = append(out, f)
		}
	}
	return out
}
