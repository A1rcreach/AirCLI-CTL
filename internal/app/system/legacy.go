package system

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/kit"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/ports"
	acct "github.com/A1rcreach/AirCLI-CTL/internal/domain/account"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/sshkey"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
)

// Legacy imports the Python airctl data once:
//
//	<root>/inventory/installs.json            services, ssh users and keys, user groups
//	<root>/.system/state/policy.json          admin groups/users
//	<root>/.system/state/approvals.json       run-as / sandbox approvals
//	<root>/.system/state/groups.json          airctl-created groups
//	<root>/.system/state/unit-backups.json    adopted unit originals (+ backups/<b>/<unit>.orig)
//
// Everything is read without following symlinks and written to the
// database in one transaction; files are left untouched (admin rollback
// can return to the Python version byte-for-byte).
type Legacy struct {
	Env      kit.Env
	Files    ports.Files
	Accounts ports.Accounts
	// UnitText returns the live unit file text ("" if missing).
	UnitText func(unit string) string
}

type legacyService struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
	Type string `json:"type"`
	Spec struct {
		Target           string            `json:"target"`
		Ports            []json.RawMessage `json:"ports"`
		Paths            []string          `json:"paths"`
		Directories      []string          `json:"directories"`
		ExecStart        []string          `json:"exec_start"`
		WorkingDirectory string            `json:"working_directory"`
		User             string            `json:"user"`
		Group            string            `json:"group"`
		EnvironmentPaths map[string]string `json:"environment_paths"`
		Environment      map[string]string `json:"environment"`
		Restart          string            `json:"restart"`
		Containers       []string          `json:"containers"`
		Description      string            `json:"description"`
	} `json:"spec"`
	Status struct {
		ServiceUnit string `json:"service_unit"`
		UnitOrigin  string `json:"unit_origin"`
		Note        string `json:"note"`
		State       string `json:"state"`
	} `json:"status"`
}

type legacyKey struct {
	Name        string `json:"name"`
	Fingerprint string `json:"fingerprint"`
	PublicKey   string `json:"public_key"`
	AddedBy     string `json:"added_by"`
	Status      string `json:"status"`
}

type legacyManifest struct {
	Version  int             `json:"version"`
	Services []legacyService `json:"services"`
	SSH      struct {
		Users []struct {
			Name    string      `json:"name"`
			UID     int         `json:"uid"`
			Managed bool        `json:"managed"`
			Policy  string      `json:"policy"`
			Keys    []legacyKey `json:"keys"`
		} `json:"users"`
	} `json:"ssh"`
	UserGroups struct {
		Groups []struct {
			Name string `json:"name"`
		} `json:"groups"`
	} `json:"user_groups"`
}

type legacyApproval struct {
	User          string `json:"user"`
	Group         string `json:"group"`
	Reason        string `json:"reason"`
	ApprovedBy    string `json:"approved_by"`
	ApprovedByUID uint32 `json:"approved_by_uid"`
	ApprovedAt    int64  `json:"approved_at"`
}

type legacyUnitBackup struct {
	Unit      string `json:"unit"`
	SHA256    string `json:"sha256"`
	CreatedAt int64  `json:"created_at"`
}

// ImportResult summarizes an import.
type ImportResult struct {
	Services   []string `json:"services"`
	Registered []string `json:"registered"`
	Adopted    []string `json:"adopted"`
	Users      []string `json:"users"`
	Keys       int      `json:"keys"`
	Groups     []string `json:"groups"`
	Approvals  int      `json:"approvals"`
	Skipped    []string `json:"skipped"`
}

func (l *Legacy) readJSON(p string, v any, required bool) error {
	b, _, err := l.Files.ReadFile(p, 32<<20)
	if errors.Is(err, os.ErrNotExist) && !required {
		return nil
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return kit.Invalid("%s: %v", p, err)
	}
	return nil
}

// plan reads the legacy files and computes the rows to insert.
type importPlan struct {
	services  []svc.Record
	approvals []svc.Approval
	backups   []svc.UnitBackup
	copies    map[string][]byte // new unit-backup path → original text
	users     []acct.Record
	keys      []sshkey.Record
	groups    []string
	policy    *ports.Policy
	result    ImportResult
}

func (l *Legacy) plan(root string) (*importPlan, error) {
	state := path.Join(root, ".system", "state")
	var man legacyManifest
	if err := l.readJSON(path.Join(root, "inventory", "installs.json"), &man, true); err != nil {
		return nil, err
	}
	if man.Version != 1 {
		return nil, kit.Invalid("unsupported installs.json version %d", man.Version)
	}
	var pol struct {
		AdminGroups []string `json:"admin_groups"`
		AdminUsers  []string `json:"admin_users"`
	}
	approvals := map[string]map[string]legacyApproval{}
	var groups struct {
		Groups []string `json:"groups"`
	}
	unitBackups := map[string]legacyUnitBackup{}
	for _, f := range []struct {
		name string
		v    any
	}{{"policy.json", &pol}, {"approvals.json", &approvals}, {"groups.json", &groups}, {"unit-backups.json", &unitBackups}} {
		if err := l.readJSON(path.Join(state, f.name), f.v, false); err != nil {
			return nil, err
		}
	}
	p := &importPlan{copies: map[string][]byte{}}
	now := l.Env.Now().Unix()
	if len(pol.AdminGroups) > 0 || len(pol.AdminUsers) > 0 {
		p.policy = &ports.Policy{AdminGroups: pol.AdminGroups, AdminUsers: pol.AdminUsers}
		if len(p.policy.AdminGroups) == 0 {
			p.policy.AdminGroups = []string{"sudo"}
		}
	}
	for _, ls := range man.Services {
		if err := validate.ServiceName(ls.Name); err != nil || !svc.Kinds[ls.Kind] {
			p.result.Skipped = append(p.result.Skipped, "service "+ls.Name+": invalid name/kind")
			continue
		}
		unit := ls.Status.ServiceUnit
		if unit != "" && validate.UnitName(unit) != nil {
			p.result.Skipped = append(p.result.Skipped, "service "+ls.Name+": invalid unit")
			continue
		}
		rec := svc.Record{Name: ls.Name, Kind: ls.Kind, Unit: unit, State: svc.StatePrepared, Note: ls.Status.Note, CreatedAt: now, UpdatedAt: now}
		spec := svc.Spec{Name: ls.Name, Kind: ls.Kind, Description: ls.Spec.Description, ExecStart: ls.Spec.ExecStart,
			Directories: ls.Spec.Directories, WorkingDirectory: ls.Spec.WorkingDirectory, EnvironmentPaths: ls.Spec.EnvironmentPaths,
			Environment: ls.Spec.Environment, Restart: ls.Spec.Restart, User: ls.Spec.User, Group: ls.Spec.Group}
		spec.Normalize(l.Env.OpsUser, l.Env.OpsGroup)
		managed := !strings.HasSuffix(ls.Type, "-manual") && ls.Status.UnitOrigin != "adopted" &&
			spec.Validate() == nil && unit == ls.Name+".service" &&
			(ls.Spec.Target == "" || ls.Spec.Target == svc.TargetDir(l.Env.Layout.Root, spec))
		if managed {
			rec.Origin = svc.OriginManaged
			rec.Spec = spec
			if ls.Status.State == "installed" && l.UnitText != nil {
				if text := l.UnitText(unit); text != "" {
					rec.State = svc.StateInstalled
					rec.UnitDigest = svc.TextDigest([]byte(text))
				}
			}
			for kind, key := range map[string]string{svc.ApprovalRunAs: "run_as", svc.ApprovalSandbox: "sandbox"} {
				if a, ok := approvals[key][ls.Name]; ok {
					ap := svc.Approval{Service: ls.Name, Kind: kind, Reason: a.Reason, ApprovedBy: a.ApprovedBy, ApprovedByUID: a.ApprovedByUID, CreatedAt: a.ApprovedAt}
					if kind == svc.ApprovalRunAs {
						rec.Spec.User, rec.Spec.Group = a.User, a.Group
						ap.User, ap.Group = a.User, a.Group
					}
					p.approvals = append(p.approvals, ap)
				}
			}
			for i := range p.approvals {
				if p.approvals[i].Service == ls.Name {
					p.approvals[i].SpecDigest = svc.Digest(rec.Spec)
				}
			}
			p.result.Services = append(p.result.Services, ls.Name)
		} else {
			rec.Origin = svc.OriginRegistered
			target := ls.Spec.Target
			if validate.AbsPath(target) != nil {
				target = svc.TargetDir(l.Env.Layout.Root, spec)
			}
			rec.Spec = svc.Spec{Name: ls.Name, Kind: ls.Kind, Target: target, Paths: ls.Spec.Paths, Containers: ls.Spec.Containers, User: ls.Spec.User, Group: ls.Spec.Group}
			for _, raw := range ls.Spec.Ports {
				var n int
				var s string
				if json.Unmarshal(raw, &n) != nil {
					if json.Unmarshal(raw, &s) == nil {
						n, _ = strconv.Atoi(s)
					}
				}
				if n > 0 && n < 65536 {
					rec.Spec.Ports = append(rec.Spec.Ports, n)
				}
			}
			if _, ok := approvals["run_as"][ls.Name]; ok {
				p.result.Skipped = append(p.result.Skipped, "run-as approval of registered service "+ls.Name+" (re-approve after converting it)")
			}
			p.result.Registered = append(p.result.Registered, ls.Name)
		}
		if ls.Status.UnitOrigin == "adopted" && unit != "" {
			for k, ub := range unitBackups {
				if ub.Unit != unit {
					continue
				}
				bname := strings.SplitN(k, "/", 2)[0]
				src := path.Join(state, "backups", bname, unit+".orig")
				text, _, err := l.Files.ReadFile(src, 1<<20)
				if err != nil || svc.TextDigest(text) != ub.SHA256 {
					p.result.Skipped = append(p.result.Skipped, "unit backup "+k+": missing or sha256 mismatch")
					continue
				}
				dst := path.Join(l.Env.Layout.UnitBackups(), ls.Name+"-"+ub.SHA256[:16]+".service")
				p.copies[dst] = text
				rec.Origin = svc.OriginAdopted
				rec.Spec = spec
				p.backups = append(p.backups, svc.UnitBackup{Service: ls.Name, Unit: unit, SHA256: ub.SHA256, Path: path.Join("/etc/systemd/system", unit), CreatedAt: ub.CreatedAt})
				p.result.Adopted = append(p.result.Adopted, ls.Name)
				break
			}
		}
		p.services = append(p.services, rec)
	}
	seenGroup := map[string]bool{}
	addGroup := func(g string) {
		if g == "" || seenGroup[g] || acct.PrivilegedGroups[g] || validate.UserName(g, "group") != nil {
			return
		}
		if _, err := l.Accounts.Group(g); err != nil {
			p.result.Skipped = append(p.result.Skipped, "group "+g+": not present on the system")
			return
		}
		seenGroup[g] = true
		p.groups = append(p.groups, g)
	}
	for _, g := range groups.Groups {
		addGroup(g)
	}
	for _, g := range man.UserGroups.Groups {
		addGroup(g.Name)
	}
	for _, u := range man.SSH.Users {
		if validate.UserName(u.Name, "user") != nil || acct.ReservedUsers[u.Name] || u.Name == l.Env.OpsUser {
			continue
		}
		live, err := l.Accounts.User(u.Name)
		if err != nil || live.UID < 1000 {
			continue
		}
		kind := acct.KindHuman
		if u.Policy == "bot" {
			kind = acct.KindBot
		}
		if u.Managed {
			p.users = append(p.users, acct.Record{Name: u.Name, Kind: kind, CreatedAt: now})
			p.result.Users = append(p.result.Users, u.Name)
		}
		for _, k := range u.Keys {
			if k.AddedBy != "airctl" && k.AddedBy != "user-paste" {
				continue
			}
			pk, err := sshkey.ParseSingle(k.PublicKey)
			if err != nil || pk.Fingerprint != k.Fingerprint {
				p.result.Skipped = append(p.result.Skipped, "key "+k.Fingerprint+" of "+u.Name+": unparsable or fingerprint mismatch")
				continue
			}
			status := k.Status
			if status != sshkey.StatusActive && status != sshkey.StatusDisabled && status != sshkey.StatusRevoked {
				status = sshkey.StatusActive
			}
			p.keys = append(p.keys, sshkey.Record{User: u.Name, Fingerprint: pk.Fingerprint, Name: k.Name, PublicKey: pk.Line(),
				Status: status, AddedBy: sshkey.AddedByImported, CreatedAt: now, UpdatedAt: now})
		}
	}
	p.result.Keys = len(p.keys)
	p.result.Groups = p.groups
	p.result.Approvals = len(p.approvals)
	sort.Strings(p.result.Skipped)
	return p, nil
}

func (m *Module) importLegacy(c *kit.Call) (any, error) {
	root := c.Params.(*api.ImportLegacyParams).Root
	if root == "" {
		root = m.Env.Layout.Root
	}
	if err := validate.AbsPath(root); err != nil {
		return nil, err
	}
	p, err := m.Legacy.plan(root)
	if err != nil {
		return nil, err
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpImportLegacy), root, c.P.UID, p.result, func(tx ports.Tx) error {
		svcs, err := tx.ListServices()
		if err != nil {
			return err
		}
		users, err := tx.ListUsers()
		if err != nil {
			return err
		}
		if len(svcs) > 0 || len(users) > 0 {
			return kit.Conflict("the database already has services or users; import-legacy runs once on an empty database")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	fail := func(err error) (any, error) { return nil, op.Abort(c.Ctx, err) }
	for dst := range p.copies {
		if err := op.Undo(c.Ctx, removeFile(dst)); err != nil {
			return fail(err)
		}
	}
	if err := op.Prepared(c.Ctx); err != nil {
		return fail(err)
	}
	if len(p.copies) > 0 {
		if err := m.Files.EnsureDir(m.Env.Layout.UnitBackups(), layout.StateMode, 0, 0); err != nil {
			return fail(err)
		}
	}
	for dst, text := range p.copies {
		_ = m.Files.Remove(dst)
		if err := m.Files.CreateExcl(dst, text, layout.PrivateFileMode, 0, 0); err != nil {
			return fail(err)
		}
	}
	if err := op.Applied(c.Ctx); err != nil {
		return fail(err)
	}
	now := m.Env.Now().Unix()
	err = op.Commit(c.Ctx, func(tx ports.Tx) error {
		if p.policy != nil {
			if err := tx.SetPolicy(*p.policy); err != nil {
				return err
			}
		}
		for _, r := range p.services {
			if err := tx.PutService(r, 0); err != nil {
				return fmt.Errorf("service %s: %w", r.Name, err)
			}
		}
		for _, a := range p.approvals {
			if err := tx.PutApproval(a); err != nil {
				return err
			}
		}
		for _, b := range p.backups {
			if err := tx.PutUnitBackup(b); err != nil {
				return err
			}
		}
		for _, g := range p.groups {
			if ok, _ := tx.HasGroup(g); !ok {
				if err := tx.AddGroup(g, now); err != nil {
					return err
				}
			}
		}
		for _, u := range p.users {
			if err := tx.PutUser(u); err != nil {
				return err
			}
		}
		for _, k := range p.keys {
			if err := tx.PutKey(k); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fail(err)
	}
	m.Events.Publish(c.Ctx, "system.imported", root, fmt.Sprintf("%d services, %d users", len(p.services), len(p.users)))
	return api.OpResult{OpID: op.ID(), Message: fmt.Sprintf("imported %d managed, %d registered, %d adopted services; %d users, %d keys, %d groups, %d approvals",
		len(p.result.Services), len(p.result.Registered), len(p.result.Adopted), len(p.result.Users), p.result.Keys, len(p.result.Groups), p.result.Approvals), Detail: p.result}, nil
}

func removeFile(p string) journal.Step { return journal.Step{Kind: journal.RemoveFile, Path: p} }
