// Package monitor is the pure model of the /aircreach monitor: it
// classifies top-level entries against the service registry, decides which
// observed paths are external dependencies of an entry, turns observations
// into deduplicated findings, and judges a post-deploy health check. It
// reports only; nothing here (or in app/monitor) ever changes the host.
package monitor

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
)

// Category is the column an item belongs to.
type Category string

const (
	Registered   Category = "registered"
	Unregistered Category = "unregistered"
	System       Category = "system"  // airctl's own directories (.system, backups)
	Ignored      Category = "ignored" // the kind directories themselves
)

// Item is one top-level thing under the root: <root>/<kind>/<name>, or an
// unexpected entry directly under the root (Kind "").
type Item struct {
	Path     string
	Kind     string
	Name     string
	Category Category
	Service  string // the owning service when registered
	UID, GID uint32
	Mode     uint32 // permission bits (07777)
	IsDir    bool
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
	FromUnit      DepSource = "unit"
	FromSymlink   DepSource = "symlink"
	FromExe       DepSource = "process.exe"
	FromCwd       DepSource = "process.cwd"
	FromFD        DepSource = "process.fd"
	FromContainer DepSource = "container.mount"
	FromSpec      DepSource = "spec"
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
	KindExternalDep   FindingKind = "external_dep"
	KindSymlinkEscape FindingKind = "symlink_escape"
	KindWorldWritable FindingKind = "world_writable"
	KindOwnerMismatch FindingKind = "owner_mismatch"
	KindPathMissing   FindingKind = "path_missing"
	KindUnitOutside   FindingKind = "unit_outside_registry"
)

// Severities of findings.
const (
	SevInfo = "info"
	SevWarn = "warn"
)

// Finding is one reportable observation; Key deduplicates it over scans.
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
	f.Key = Key(k, subject, detail)
	return f
}

// Key is the deduplication key: sha256(kind|subject|detail) with the
// detail normalized (whitespace collapsed).
func Key(k FindingKind, subject, detail string) string {
	s := sha256.Sum256([]byte(string(k) + "|" + subject + "|" + strings.Join(strings.Fields(detail), " ")))
	return hex.EncodeToString(s[:])
}

// Own names airctl's own top-level directories.
var Own = map[string]bool{".system": true, "backups": true}

// Under reports whether p is dir or below it (lexically).
func Under(p, dir string) bool {
	p, dir = path.Clean(p), path.Clean(dir)
	return p == dir || dir == "/" || strings.HasPrefix(p, dir+"/")
}

// Covering returns the registered service whose directory or
// Monitor.Paths covers p ("" when none).
func Covering(p string, services []service.Record, root string) string {
	for _, r := range services {
		if Under(p, service.TargetDir(root, r.Spec)) {
			return r.Name()
		}
		for _, mp := range r.Spec.Monitor.Paths {
			if Under(p, mp) {
				return r.Name()
			}
		}
	}
	return ""
}

// Classify assigns categories from the registry. Kind directories are
// Ignored (their children are the items), airctl's own directories System,
// anything else directly under the root is Unregistered.
func Classify(items []Item, services []service.Record, root string) []Item {
	out := make([]Item, 0, len(items))
	for _, it := range items {
		it.Service = ""
		switch {
		case it.Kind == "" && Own[it.Name]:
			it.Category = System
		case it.Kind == "" && service.Kinds[it.Name] && it.IsDir:
			it.Category = Ignored
		default:
			if s := Covering(it.Path, services, root); s != "" {
				it.Category, it.Service = Registered, s
			} else {
				it.Category = Unregistered
			}
		}
		out = append(out, it)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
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
		if Under(p, a) || strings.HasPrefix(p, a) && strings.HasSuffix(a, ":") {
			return true
		}
	}
	return strings.HasSuffix(p, " (deleted)")
}

// ExternalDeps decides which observed paths are external to an item: not
// below its directory, not below the owning spec's Monitor.Paths, not a
// system path. Declared marks paths below Monitor.ExternalDeps.
func ExternalDeps(item Item, observed []ObservedPath, spec *service.Spec) []ExternalDep {
	seen := map[string]bool{}
	var out []ExternalDep
	for _, o := range observed {
		p := path.Clean(o.Path)
		if !strings.HasPrefix(o.Path, "/") {
			continue
		}
		if Under(p, item.Path) || allowed(p) {
			continue
		}
		d := ExternalDep{Item: item.Path, Path: p, Source: o.Source, Detail: o.Detail}
		if spec != nil {
			own := false
			for _, mp := range spec.Monitor.Paths {
				own = own || Under(p, mp)
			}
			if own {
				continue
			}
			for _, ed := range spec.Monitor.ExternalDeps {
				d.Declared = d.Declared || Under(p, ed)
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
		if t := LinkTarget(e); !Under(t, item.Path) {
			out = append(out, newFinding(KindSymlinkEscape, e.Path, "-> "+t, SevWarn))
		}
	case e.Mode&0o002 != 0 && !(e.Type == TypeDir && e.Mode&0o1000 != 0):
		out = append(out, newFinding(KindWorldWritable, e.Path, fmt.Sprintf("mode %04o", e.Mode), SevWarn))
	}
	return out
}

// UnregisteredFindings reports every unregistered item.
func UnregisteredFindings(items []Item) []Finding {
	var out []Finding
	for _, it := range items {
		if it.Category == Unregistered {
			what := "file"
			if it.IsDir {
				what = "directory"
			}
			out = append(out, newFinding(KindUnregistered, it.Path, what+" not covered by any service", SevWarn))
		}
	}
	return out
}

// DepFindings reports external dependencies; declared ones are info.
func DepFindings(deps []ExternalDep) []Finding {
	var out []Finding
	for _, d := range deps {
		sev := SevWarn
		if d.Declared {
			sev = SevInfo
		}
		f := newFinding(KindExternalDep, d.Item, fmt.Sprintf("%s via %s", d.Path, d.Source), sev)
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
// record claims them.
func UnitFindings(units []UnitRef, services []service.Record, root string) []Finding {
	claimed := map[string]bool{}
	for _, r := range services {
		if n := r.UnitName(); n != "" {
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
			if p != "" && Under(p, root) {
				hit = append(hit, p)
			}
		}
		if len(hit) > 0 {
			out = append(out, newFinding(KindUnitOutside, u.Name, "points into "+strings.Join(hit, ", "), SevWarn))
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
// service record covers (the pid is left out of the key: it changes).
func ListenerFindings(ls []StrayListener, services []service.Record, root string) []Finding {
	var out []Finding
	for _, l := range ls {
		if Covering(l.Path, services, root) == "" {
			out = append(out, newFinding(KindUnregistered, l.Path, fmt.Sprintf("process listening on port %d", l.Port), SevWarn))
		}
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
// the service's run identity (uid/gid of 0 in want means unknown).
func PathFindings(svc string, ps []PathState, wantUID, wantGID uint32) []Finding {
	var out []Finding
	for _, p := range ps {
		switch {
		case !p.Exists:
			out = append(out, newFinding(KindPathMissing, svc, p.Path+" does not exist", SevWarn))
		case wantUID != 0 && p.UID != wantUID && p.UID != 0:
			out = append(out, newFinding(KindOwnerMismatch, svc, fmt.Sprintf("%s owned by uid %d, service runs as %d", p.Path, p.UID, wantUID), SevWarn))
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
