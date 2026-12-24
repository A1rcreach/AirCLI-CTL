package service

import (
	"encoding/json"
	"fmt"
	"slices"
	"unicode/utf8"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// composeService loads a compose project service.
func (m *Module) composeService(c *module.Call, name string) (svc.Record, error) {
	rec, _, err := m.load(c.Ctx, name)
	if err != nil {
		return rec, err
	}
	if d := rec.Spec.Runtime.Docker; d == nil || d.Project == "" {
		return rec, fault.User(fault.Unsupported, "err.detail.service.is_not_a_compose_project", map[string]string{"service": fmt.Sprint(name)}, "service %s is not a compose project", name)
	}
	return rec, nil
}

func versionInfo(v port.ComposeVersion) api.ComposeVersionInfo {
	return api.ComposeVersionInfo{Version: v.Version, Path: v.Path, SHA256: v.SHA256, Size: v.Size, Source: v.Source, Author: v.Author, Note: v.Note, CreatedAt: v.CreatedAt}
}

// composeHistory lists the recorded versions (service.compose.history).
func (m *Module) composeHistory(c module.TypedCall[api.NameParams]) (any, error) {
	name := c.Params.Name
	if _, err := m.composeService(c.Call, name); err != nil {
		return nil, err
	}
	out := api.ComposeHistoryResult{Versions: []api.ComposeVersionInfo{}}
	err := m.Store.Read(c.Ctx, func(tx Repo) error {
		vs, err := tx.ComposeVersions(name)
		for _, v := range vs {
			out.Versions = append(out.Versions, versionInfo(v))
		}
		return err
	})
	return out, err
}

// composeShow reads one version with its text (service.compose.show).
func (m *Module) composeShow(c module.TypedCall[api.ComposeShowParams]) (any, error) {
	p := c.Params
	if _, err := m.composeService(c.Call, p.Name); err != nil {
		return nil, err
	}
	if p.Version < 0 {
		return nil, fault.User(fault.Invalid, "err.detail.service.version_1_more_0_none_newest", nil, "version must be 1 or more (0 or none: the newest)")
	}
	var out api.ComposeVersionResult
	err := m.Store.Read(c.Ctx, func(tx Repo) error {
		v, err := tx.ComposeVersion(p.Name, p.Version)
		out = api.ComposeVersionResult{ComposeVersionInfo: versionInfo(v), Text: v.Text}
		return err
	})
	return out, err
}

// newest is the newest version of each path.
func newest(vs []port.ComposeVersion) map[string]port.ComposeVersion {
	out := map[string]port.ComposeVersion{}
	for _, v := range vs {
		if cur, ok := out[v.Path]; !ok || v.Version > cur.Version {
			out[v.Path] = v
		}
	}
	return out
}

// composeImport records the project's files as the host agent reads them
// (compose.files): a new version for each file whose text differs from
// its newest one. A registered (external) project may be imported too:
// nothing on the machine changes (service.compose.import).
func (m *Module) composeImport(c module.TypedCall[api.ComposeImportParams]) (any, error) {
	p := c.Params
	if err := validate.Text(p.Note, "note", 300); p.Note != "" && err != nil {
		return nil, err
	}
	if _, err := m.composeService(c.Call, p.Name); err != nil {
		return nil, err
	}
	if err := m.requireHostCapabilityReady(c.Ctx, api.RuntimeDocker); err != nil {
		return nil, err
	}
	params, _ := json.Marshal(api.ExtServiceParams{Name: p.Name})
	a, err := m.Machine.Ext(c.Ctx, api.ExtCall{Runtime: api.RuntimeDocker, Name: api.ExtDockerComposeFiles, Service: p.Name, Params: params})
	if err != nil {
		return nil, err
	}
	var files api.ExtComposeFilesResult
	if err := json.Unmarshal(a.Result, &files); err != nil {
		return nil, err
	}
	out := api.ComposeImportResult{Recorded: []api.ComposeVersionInfo{}, Unchanged: []string{}, Missing: files.Missing}
	now := m.Env.Clock.Now().Unix()
	err = m.Store.Write(c.Ctx, func(tx Repo) error {
		out.Recorded, out.Unchanged = out.Recorded[:0], out.Unchanged[:0]
		vs, err := tx.ComposeVersions(p.Name)
		if err != nil {
			return err
		}
		last := newest(vs)
		for _, f := range files.Files {
			if cur, ok := last[f.Path]; ok && cur.SHA256 == f.SHA256 {
				out.Unchanged = append(out.Unchanged, f.Path)
				continue
			}
			v := port.ComposeVersion{Service: p.Name, Path: f.Path, Text: f.Text, SHA256: f.SHA256, Size: len(f.Text), Source: api.ComposeSourceImport,
				Author: c.Caller.User, Note: p.Note, CreatedAt: now}
			if v.Version, err = tx.AddComposeVersion(v); err != nil {
				return err
			}
			out.Recorded = append(out.Recorded, versionInfo(v))
		}
		return nil
	})
	return out, err
}

// composeSet writes one of an adopted project's files (plan step
// compose.write, reversible) and records it as a new version once the
// plan committed; the newest version of the file must be the one the
// caller saw. A registered project is read-only (service.compose.set).
func (m *Module) composeSet(c module.TypedCall[api.ComposeSetParams]) (any, error) {
	p := c.Params
	if err := validate.Text(p.Note, "note", 300); p.Note != "" && err != nil {
		return nil, err
	}
	if len(p.Text) == 0 || len(p.Text) > api.ComposeMaxFile || !utf8.ValidString(p.Text) {
		return nil, fault.User(fault.Invalid, "err.detail.docker.compose_file_1_byte_bytes_utf", map[string]string{"value": fmt.Sprint(api.ComposeMaxFile)}, "a compose file is 1 byte to %d bytes of UTF-8 text", api.ComposeMaxFile)
	}
	rec, err := m.composeService(c.Call, p.Name)
	if err != nil {
		return nil, err
	}
	if rec.Origin != svc.OriginAdopted {
		return nil, fault.User(fault.Conflict, "err.detail.service.service_external_compose_project_registered_read", map[string]string{"service": fmt.Sprint(p.Name)}, "service %s is an external compose project (registered): read-only; adopt it to write its file", p.Name)
	}
	if err := stale(c.Call, rec); err != nil {
		return nil, err
	}
	if err := m.requireRecordHostCapabilityReady(c.Ctx, rec); err != nil {
		return nil, err
	}
	var cur port.ComposeVersion
	if err := m.Store.Read(c.Ctx, func(tx Repo) error {
		vs, err := tx.ComposeVersions(p.Name)
		cur = newest(vs)[p.Path]
		return err
	}); err != nil {
		return nil, err
	}
	if cur.Version != p.ExpectVersion {
		return nil, fault.User(fault.Conflict, "err.detail.service.newest_version_read_again_service_compose", map[string]string{"path": fmt.Sprint(p.Path), "version": fmt.Sprint(cur.Version), "expect": fmt.Sprint(p.ExpectVersion)}, "the newest version of %s is %d, not %d: read it again (service compose show)", p.Path, cur.Version, p.ExpectVersion)
	}
	sum := sha256hex.Sum([]byte(p.Text))
	if cur.SHA256 == sum {
		return nil, fault.User(fault.Conflict, "err.detail.service.version_of_already_has_this_text", map[string]string{"version": fmt.Sprint(cur.Version), "value": fmt.Sprint(p.Path)}, "version %d of %s already has this text", cur.Version, p.Path)
	}
	before, err := m.observe(c.Ctx, p.Name, false)
	if err != nil {
		return nil, err
	}
	if sup := before.Capabilities.Ext[api.ExtDockerComposeWrite]; !sup.OK {
		return nil, refuseAPI(sup.Reason, "compose file of service %s: %s", p.Name, sup.Reason.Key)
	}
	if !slices.Contains(composeFiles(before), p.Path) {
		return nil, fault.User(fault.Invalid, "err.detail.docker.file_compose_project", map[string]string{"name": fmt.Sprint(p.Path), "project": fmt.Sprint(rec.Spec.Runtime.Docker.Project)}, "%s is not a file of compose project %s", p.Path, rec.Spec.Runtime.Docker.Project)
	}
	write, err := extStep(p.Name, api.ExtDockerComposeWrite, rec.Spec.Identity(), api.ExtComposeWriteParams{Name: p.Name, Path: p.Path, Text: p.Text})
	if err != nil {
		return nil, err
	}
	reg, err := m.registerStep(c.Ctx, rec)
	if err != nil {
		return nil, err
	}
	v := port.ComposeVersion{Service: p.Name, Path: p.Path, Text: p.Text, SHA256: sum, Size: len(p.Text), Source: api.ComposeSourceSet,
		Author: c.Caller.User, Note: p.Note, CreatedAt: m.Env.Clock.Now().Unix()}
	st, err := m.commit(c.Call, change{Compose: &v}, event{api.EventServiceExtApplied, p.Name, api.ExtDockerComposeWrite}, p.Name, rec.Revision, reg, write)
	if err != nil {
		return nil, err
	}
	return result(st, api.Result("result.service.compose_written", "path", p.Path, "name", p.Name)), nil
}

// composeFiles are the files of an observed compose project.
func composeFiles(o api.ServiceObservation) []string {
	if o.Native.Compose == nil {
		return nil
	}
	return o.Native.Compose.ConfigFiles
}
