package service

import (
	"encoding/json"
	"fmt"
	"slices"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/cfgver"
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

// composeHistory lists the recorded versions with bounded pagination (service.compose.history).
func (m *Module) composeHistory(c module.TypedCall[api.ServiceConfigHistoryParams]) (any, error) {
	p := c.Params
	if p.Limit < 0 || p.BeforeRevision < 0 {
		return nil, fault.User(fault.Invalid, "err.detail.service.version_1_more_0_none_newest", nil, "limit and before_revision must be non-negative")
	}
	if _, err := m.composeService(c.Call, p.Name); err != nil {
		return nil, err
	}
	var page port.ConfigVersionPage
	err := m.Store.Read(c.Ctx, func(tx Repo) error {
		var err error
		page, err = tx.ListConfigVersions(string(cfgver.DomainCompose), p.Name, port.ConfigVersionFilter{
			Path:           p.Path,
			BeforeRevision: p.BeforeRevision,
			Limit:          p.Limit,
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	return configHistoryResult(cfgver.DomainCompose, p.Name, page), nil
}

// composeShow reads one sanitized version with its text (service.compose.show).
func (m *Module) composeShow(c module.TypedCall[api.ServiceConfigShowParams]) (any, error) {
	p := c.Params
	if _, err := m.composeService(c.Call, p.Name); err != nil {
		return nil, err
	}
	if p.Revision < 0 {
		return nil, fault.User(fault.Invalid, "err.detail.service.version_1_more_0_none_newest", nil, "revision must be 1 or more (0 or none: the newest)")
	}
	var out api.ConfigVersionResult
	err := m.Store.Read(c.Ctx, func(tx Repo) error {
		v, err := tx.GetConfigVersion(string(cfgver.DomainCompose), p.Name, p.Revision)
		if err != nil {
			return err
		}
		out = api.ConfigVersionResult{ConfigVersionInfo: configVersionInfo(v), Text: v.Text}
		return nil
	})
	return out, err
}

// composeImport records the project's files as the host agent reads them
// (compose.files): a new sanitized version for each file whose sanitized text
// differs from its newest one. A registered (external) project may be imported
// too: nothing on the machine changes (service.compose.import).
func (m *Module) composeImport(c module.TypedCall[api.ComposeImportParams]) (any, error) {
	p := c.Params
	if err := validate.Text(p.Note, "note", 300); p.Note != "" && err != nil {
		return nil, err
	}
	if _, err := m.composeService(c.Call, p.Name); err != nil {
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
	out := api.ComposeImportResult{Recorded: []api.ConfigVersionInfo{}, Unchanged: []string{}, Missing: files.Missing}
	now := m.Env.Clock.Now().Unix()
	err = m.Store.Write(c.Ctx, func(tx Repo) error {
		out.Recorded, out.Unchanged = out.Recorded[:0], out.Unchanged[:0]
		for _, f := range files.Files {
			clean, _ := cfgver.Sanitize(cfgver.DomainCompose, f.Text)
			sum := cfgver.Digest(clean)
			cur, ok, err := tx.LatestConfigVersion(string(cfgver.DomainCompose), p.Name, f.Path)
			if err != nil {
				return err
			}
			if ok && cur.SHA256 == sum {
				out.Unchanged = append(out.Unchanged, f.Path)
				continue
			}
			v := port.ConfigVersion{
				Domain:    string(cfgver.DomainCompose),
				Target:    p.Name,
				Path:      f.Path,
				Text:      clean,
				SHA256:    sum,
				Size:      len(clean),
				Source:    api.ConfigSourceImport,
				Author:    c.Caller.User,
				Note:      p.Note,
				CreatedAt: now,
			}
			if v.Revision, err = tx.AddConfigVersion(v); err != nil {
				return err
			}
			out.Recorded = append(out.Recorded, configVersionInfo(v))
		}
		return nil
	})
	return out, err
}

// composePreview dry-runs a proposed compose file edit without modifying the
// machine or database (service.compose.preview).
func (m *Module) composePreview(c module.TypedCall[api.ComposePreviewParams]) (any, error) {
	p := c.Params
	if err := cfgver.ValidateText(p.Text, false); err != nil {
		return nil, fault.User(fault.Invalid, "err.detail.docker.compose_file_1_byte_bytes_utf", map[string]string{"value": fmt.Sprint(api.ComposeMaxFile)}, "a compose file is 1 byte to %d bytes of UTF-8 text", api.ComposeMaxFile)
	}
	rec, err := m.composeService(c.Call, p.Name)
	if err != nil {
		return nil, err
	}
	var cur port.ConfigVersion
	if err := m.Store.Read(c.Ctx, func(tx Repo) error {
		var err error
		cur, _, err = tx.LatestConfigVersion(string(cfgver.DomainCompose), p.Name, p.Path)
		return err
	}); err != nil {
		return nil, err
	}

	var issues []cfgver.Issue
	if rec.Origin != svc.OriginAdopted {
		issues = append(issues, cfgver.Issue{
			Severity: cfgver.SeverityError,
			Code:     "compose_read_only_registered",
			Message:  fmt.Sprintf("service %s is a registered external compose project (read-only); adopt it to write files", p.Name),
		})
	}
	if before, oerr := m.observe(c.Ctx, p.Name, false); oerr == nil {
		if files := composeFiles(before); len(files) > 0 && !slices.Contains(files, p.Path) {
			issues = append(issues, cfgver.Issue{
				Severity: cfgver.SeverityError,
				Code:     "compose_path_not_in_project",
				Message:  fmt.Sprintf("%s is not a file of compose project %s", p.Path, rec.Spec.Runtime.Docker.Project),
			})
		}
	}

	return buildDiffPlan(cfgver.DomainCompose, p.Name, p.Path, cur.Revision, cur.SHA256, cur.Text, p.Text, issues), nil
}

// composeSet writes one of an adopted project's files (plan step compose.write,
// reversible) and records its sanitized text as a new immutable version once
// the plan committed; the newest version of the file must match ExpectRevision
// (and ExpectSHA256 when provided). A registered project is read-only
// (service.compose.set).
func (m *Module) composeSet(c module.TypedCall[api.ComposeSetParams]) (any, error) {
	p := c.Params
	if p.ExpectRevision < 0 {
		return nil, fault.User(fault.Invalid, "err.detail.service.version_1_more_0_none_newest", nil, "expect_revision must be non-negative")
	}
	if err := validate.Text(p.Note, "note", 300); p.Note != "" && err != nil {
		return nil, err
	}
	if err := cfgver.ValidateText(p.Text, false); err != nil {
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
	var cur port.ConfigVersion
	if err := m.Store.Read(c.Ctx, func(tx Repo) error {
		var err error
		cur, _, err = tx.LatestConfigVersion(string(cfgver.DomainCompose), p.Name, p.Path)
		return err
	}); err != nil {
		return nil, err
	}
	if mismatch := cfgver.CheckLock(cur.Revision, cur.SHA256, p.ExpectRevision, p.ExpectSHA256); mismatch != nil {
		return nil, fault.User(fault.Conflict, "err.detail.service.newest_version_read_again_service_compose",
			map[string]string{"path": fmt.Sprint(p.Path), "version": fmt.Sprint(cur.Revision), "expect": fmt.Sprint(p.ExpectRevision)},
			"the newest version of %s is %d, not %d: read it again (service compose show)", p.Path, cur.Revision, p.ExpectRevision)
	}
	clean, _ := cfgver.Sanitize(cfgver.DomainCompose, p.Text)
	sum := cfgver.Digest(clean)
	if cur.SHA256 == sum && cur.Revision > 0 {
		return nil, fault.User(fault.Conflict, "err.detail.service.version_of_already_has_this_text", map[string]string{"version": fmt.Sprint(cur.Revision), "value": fmt.Sprint(p.Path)}, "version %d of %s already has this text", cur.Revision, p.Path)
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
	v := port.ConfigVersion{
		Domain:    string(cfgver.DomainCompose),
		Target:    p.Name,
		Path:      p.Path,
		Text:      clean,
		SHA256:    sum,
		Size:      len(clean),
		Source:    api.ConfigSourceSet,
		Author:    c.Caller.User,
		Note:      p.Note,
		CreatedAt: m.Env.Clock.Now().Unix(),
	}
	expRev := p.ExpectRevision
	st, err := m.commit(c.Call, change{
		ConfigVersion:        &v,
		ExpectConfigRevision: &expRev,
		ExpectConfigSHA256:   p.ExpectSHA256,
	}, event{api.EventServiceExtApplied, p.Name, api.ExtDockerComposeWrite}, p.Name, rec.Revision, reg, write)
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
