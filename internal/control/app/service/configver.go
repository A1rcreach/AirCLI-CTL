package service

import (
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/cfgver"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

func configVersionInfo(v port.ConfigVersion) api.ConfigVersionInfo {
	return api.ConfigVersionInfo{
		Domain:    v.Domain,
		Target:    v.Target,
		Revision:  v.Revision,
		Path:      v.Path,
		SHA256:    v.SHA256,
		Size:      v.Size,
		Source:    v.Source,
		Author:    v.Author,
		Note:      v.Note,
		CreatedAt: v.CreatedAt,
	}
}

func configHistoryResult(domain cfgver.Domain, target string, page port.ConfigVersionPage) api.ConfigHistoryResult {
	out := api.ConfigHistoryResult{
		Domain:     string(domain),
		Target:     target,
		Versions:   make([]api.ConfigVersionInfo, 0, len(page.Versions)),
		Total:      page.Total,
		HasMore:    page.HasMore,
		NextBefore: page.NextBefore,
	}
	for _, v := range page.Versions {
		out.Versions = append(out.Versions, configVersionInfo(v))
	}
	return out
}

func buildDiffPlan(domain cfgver.Domain, target, path string, curRev int, curSHA, curText, rawProposed string, issues []cfgver.Issue) api.ConfigDiffPlan {
	sanitizedProposed, redacted := cfgver.Sanitize(domain, rawProposed)
	proposedSHA := cfgver.Digest(sanitizedProposed)
	if redacted > 0 {
		issues = append(issues, cfgver.Issue{
			Severity: cfgver.SeverityInfo,
			Code:     "sensitive_lines_redacted",
			Message:  fmt.Sprintf("%d line(s) containing environment values or secret-like tokens were redacted from diff and version snapshots", redacted),
		})
	}
	oldLabel := fmt.Sprintf("a/%s@r%d", target, curRev)
	newLabel := fmt.Sprintf("b/%s@proposed", target)
	if path != "" {
		oldLabel = fmt.Sprintf("a/%s@r%d", path, curRev)
		newLabel = fmt.Sprintf("b/%s@proposed", path)
	}
	diff := cfgver.Diff(curText, sanitizedProposed, oldLabel, newLabel)
	risk := cfgver.AssessRisk(domain, curText, sanitizedProposed, diff, issues)

	hunks := make([]api.ConfigDiffHunk, 0, len(diff.Hunks))
	for _, h := range diff.Hunks {
		lines := make([]api.ConfigDiffLine, 0, len(h.Lines))
		for _, ln := range h.Lines {
			lines = append(lines, api.ConfigDiffLine{Kind: ln.Kind, Text: ln.Text})
		}
		hunks = append(hunks, api.ConfigDiffHunk{
			OldStart: h.OldStart,
			OldCount: h.OldCount,
			NewStart: h.NewStart,
			NewCount: h.NewCount,
			Lines:    lines,
		})
	}
	apiIssues := make([]api.ConfigValidationIssue, 0, len(issues))
	for _, iss := range issues {
		apiIssues = append(apiIssues, api.ConfigValidationIssue{
			Severity: string(iss.Severity),
			Code:     iss.Code,
			Message:  iss.Message,
		})
	}
	return api.ConfigDiffPlan{
		Domain:           string(domain),
		Target:           target,
		Path:             path,
		ExpectedRevision: curRev,
		ExpectedSHA256:   curSHA,
		ProposedSHA256:   proposedSHA,
		Changed:          diff.Changed,
		Added:            diff.Added,
		Removed:          diff.Removed,
		Truncated:        diff.Truncated,
		RedactedLines:    redacted,
		UnifiedDiff:      diff.Unified,
		Hunks:            hunks,
		RiskLevel:        string(risk),
		Issues:           apiIssues,
		Stateless:        true,
	}
}

// sanitizedUnitVersion builds an immutable, sanitized systemd_unit ConfigVersion
// ready to be committed atomically with the service plan.
func (m *Module) sanitizedUnitVersion(serviceName, unitName, rawText, source, author, note string) port.ConfigVersion {
	clean, _ := cfgver.Sanitize(cfgver.DomainSystemdUnit, rawText)
	return port.ConfigVersion{
		Domain:    string(cfgver.DomainSystemdUnit),
		Target:    serviceName,
		Path:      unitName,
		Text:      clean,
		SHA256:    cfgver.Digest(clean),
		Size:      len(clean),
		Source:    source,
		Author:    author,
		Note:      note,
		CreatedAt: m.Env.Clock.Now().Unix(),
	}
}

// systemdService loads a systemd service that owns or renders a unit.
func (m *Module) systemdService(c *module.Call, name string) (svc.Record, svc.Grants, error) {
	rec, apps, err := m.load(c.Ctx, name)
	if err != nil {
		return rec, apps, err
	}
	if rec.UnitName() == "" {
		return rec, apps, fault.User(fault.Unsupported, "err.detail.service.has_no_unit", map[string]string{"service": fmt.Sprint(name)}, "service %s has no unit", name)
	}
	return rec, apps, nil
}

// unitHistory lists bounded immutable systemd unit versions (service.unit.history).
func (m *Module) unitHistory(c module.TypedCall[api.ServiceConfigHistoryParams]) (any, error) {
	p := c.Params
	if p.Limit < 0 || p.BeforeRevision < 0 {
		return nil, fault.User(fault.Invalid, "err.detail.service.version_1_more_0_none_newest", nil, "limit and before_revision must be non-negative")
	}
	if _, _, err := m.systemdService(c.Call, p.Name); err != nil {
		return nil, err
	}
	var page port.ConfigVersionPage
	err := m.Store.Read(c.Ctx, func(tx Repo) error {
		var err error
		page, err = tx.ListConfigVersions(string(cfgver.DomainSystemdUnit), p.Name, port.ConfigVersionFilter{
			Path:           p.Path,
			BeforeRevision: p.BeforeRevision,
			Limit:          p.Limit,
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	return configHistoryResult(cfgver.DomainSystemdUnit, p.Name, page), nil
}

// unitShow reads one immutable systemd unit version (service.unit.show).
func (m *Module) unitShow(c module.TypedCall[api.ServiceConfigShowParams]) (any, error) {
	p := c.Params
	if p.Revision < 0 {
		return nil, fault.User(fault.Invalid, "err.detail.service.version_1_more_0_none_newest", nil, "revision must be 1 or more (0 or none: the newest)")
	}
	if _, _, err := m.systemdService(c.Call, p.Name); err != nil {
		return nil, err
	}
	var out api.ConfigVersionResult
	err := m.Store.Read(c.Ctx, func(tx Repo) error {
		v, err := tx.GetConfigVersion(string(cfgver.DomainSystemdUnit), p.Name, p.Revision)
		if err != nil {
			return err
		}
		out = api.ConfigVersionResult{ConfigVersionInfo: configVersionInfo(v), Text: v.Text}
		return nil
	})
	return out, err
}

// unitPreview dry-runs a systemd unit drop-in diff plan (service.unit.preview).
func (m *Module) unitPreview(c module.TypedCall[api.UnitPreviewParams]) (any, error) {
	p := c.Params
	if p.Spec != nil && p.RollbackRevision > 0 {
		return nil, fault.User(fault.Invalid, "err.detail.service.invalid_service_contract", nil, "specify either spec or rollback_revision, not both")
	}
	if p.RollbackRevision < 0 {
		return nil, fault.User(fault.Invalid, "err.detail.service.version_1_more_0_none_newest", nil, "rollback_revision must be non-negative")
	}
	rec, apps, err := m.systemdService(c.Call, p.Name)
	if err != nil {
		return nil, err
	}

	var latest port.ConfigVersion
	var hasLatest bool
	var rollbackVer port.ConfigVersion
	if err := m.Store.Read(c.Ctx, func(tx Repo) error {
		var err error
		latest, hasLatest, err = tx.LatestConfigVersion(string(cfgver.DomainSystemdUnit), p.Name, "")
		if err != nil {
			return err
		}
		if p.RollbackRevision > 0 {
			rollbackVer, err = tx.GetConfigVersion(string(cfgver.DomainSystemdUnit), p.Name, p.RollbackRevision)
			if err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}

	var issues []cfgver.Issue
	curRev := latest.Revision
	curSHA := latest.SHA256
	curText := latest.Text
	unitPath := rec.UnitName()
	if hasLatest && latest.Path != "" {
		unitPath = latest.Path
	}

	// If no history recorded yet, try to seed baseline from live host artifact (sanitized).
	if !hasLatest && rec.Installed {
		if obs, oerr := m.observe(c.Ctx, p.Name, true); oerr == nil && obs.Artifact != "" {
			curText, _ = cfgver.Sanitize(cfgver.DomainSystemdUnit, obs.Artifact)
		}
	}

	var proposedRaw string
	if p.RollbackRevision > 0 {
		proposedRaw = rollbackVer.Text
		issues = append(issues, cfgver.Issue{
			Severity: cfgver.SeverityInfo,
			Code:     "unit_rollback_preview_only",
			Message:  fmt.Sprintf("previewing historical revision %d; systemd drop-ins are rendered from service spec to preserve hardening invariants", p.RollbackRevision),
		})
	} else {
		targetSpec := rec.Spec
		if p.Spec != nil {
			sp, err := specFromAPI(*p.Spec)
			if err != nil {
				return nil, err
			}
			l, err := m.layout(c.Ctx)
			if err != nil {
				return nil, err
			}
			sp.Normalize(rec.Origin, l.defaults())
			if sp.Name != p.Name {
				return nil, fault.User(fault.Invalid, "err.detail.service.invalid_service_contract", nil, "proposed spec name %q does not match service %q", sp.Name, p.Name)
			}
			if err := checkSpec(sp, rec.Origin, apps.Kinds(), l.ops()); err != nil {
				issues = append(issues, cfgver.Issue{
					Severity: cfgver.SeverityError,
					Code:     "spec_validation_failed",
					Message:  err.Error(),
				})
			}
			targetSpec = sp
		}
		if !rec.Renders() {
			issues = append(issues, cfgver.Issue{
				Severity: cfgver.SeverityError,
				Code:     "unit_not_renderable",
				Message:  fmt.Sprintf("service %s does not render an AirCreach systemd drop-in", p.Name),
			})
		} else {
			if ops, oerr := m.ops(c.Ctx); oerr == nil {
				probeRec := rec
				probeRec.Spec = targetSpec
				if gerr := granted(probeRec, apps, ops); gerr != nil {
					issues = append(issues, cfgver.Issue{
						Severity: cfgver.SeverityWarn,
						Code:     "privilege_grant_required",
						Message:  gerr.Error(),
					})
				}
			}
			art, _, err := m.render(c.Ctx, targetSpec)
			if err != nil {
				return nil, err
			}
			unitPath = art.Unit
			proposedRaw = art.Text
		}
	}

	return buildDiffPlan(cfgver.DomainSystemdUnit, p.Name, unitPath, curRev, curSHA, curText, proposedRaw, issues), nil
}

// unitApply renders and applies the service's current systemd unit drop-in
// with optimistic-lock verification against the latest recorded systemd_unit
// revision (service.unit.apply).
func (m *Module) unitApply(c module.TypedCall[api.UnitApplyParams]) (any, error) {
	p := c.Params
	if p.ExpectRevision < 0 {
		return nil, fault.User(fault.Invalid, "err.detail.service.version_1_more_0_none_newest", nil, "expect_revision must be non-negative")
	}
	if err := validate.Text(p.Note, "note", 300); p.Note != "" && err != nil {
		return nil, err
	}
	rec, apps, err := m.systemdService(c.Call, p.Name)
	if err != nil {
		return nil, err
	}
	if err := stale(c.Call, rec); err != nil {
		return nil, err
	}
	if rec.Origin == svc.OriginRegistered || !rec.Renders() {
		return nil, fault.User(fault.Conflict, "err.detail.service.service_registration_installed", map[string]string{"service": fmt.Sprint(p.Name)}, "service %s cannot apply a managed systemd drop-in", p.Name)
	}
	if err := safe(rec); err != nil {
		return nil, err
	}
	ops, err := m.ops(c.Ctx)
	if err != nil {
		return nil, err
	}
	if err := granted(rec, apps, ops); err != nil {
		return nil, err
	}

	// Verify optimistic lock BEFORE touching the host agent.
	var latest port.ConfigVersion
	if err := m.Store.Read(c.Ctx, func(tx Repo) error {
		var err error
		latest, _, err = tx.LatestConfigVersion(string(cfgver.DomainSystemdUnit), p.Name, "")
		return err
	}); err != nil {
		return nil, err
	}
	if mismatch := cfgver.CheckLock(latest.Revision, latest.SHA256, p.ExpectRevision, p.ExpectSHA256); mismatch != nil {
		return nil, fault.User(fault.Conflict, "err.detail.service.config_version_conflict",
			map[string]string{"target": p.Name, "version": fmt.Sprint(mismatch.CurrentRevision), "expect": fmt.Sprint(mismatch.ExpectedRevision)},
			"systemd unit version conflict for %s: %v", p.Name, mismatch)
	}

	art, delivered, err := m.render(c.Ctx, rec.Spec)
	if err != nil {
		return nil, err
	}
	before, err := m.observe(c.Ctx, p.Name, false)
	if err != nil {
		return nil, err
	}
	if rec.Origin == svc.OriginManaged && !rec.Installed && before.Present && before.ArtifactDigest == "" {
		return nil, fault.User(fault.Conflict, "err.detail.service.unit_already_exists_admin_adopt", map[string]string{"unit": fmt.Sprint(art.Unit)}, "unit %s already exists; an admin can adopt it", art.Unit)
	}
	dropin, err := step(api.IntentUnitDropinApply, art.Unit, before.ArtifactDigest, api.UnitDropin{Content: art.Text})
	if err != nil {
		return nil, err
	}
	run := api.IntentServiceStart
	if active(before) {
		run = api.IntentServiceRestart
	}
	next := rec
	next.Installed = true
	next.ArtifactDigest = art.Digest
	next.Delivered = delivered
	next.Spec.Desired.State, next.Spec.Desired.Enabled = svc.RunRunning, svc.Bool(true)

	cv := m.sanitizedUnitVersion(p.Name, art.Unit, art.Text, api.ConfigSourceApply, c.Caller.User, p.Note)
	expRev := p.ExpectRevision
	st, err := m.putWithVersion(c.Call, next, rec.Revision, nil, &cv, &expRev, p.ExpectSHA256,
		event{api.EventServiceInstalled, p.Name, art.Unit}, nil,
		[]api.Step{dropin, {Intent: api.IntentServiceEnable, Target: p.Name}, {Intent: run, Target: p.Name}})
	if err != nil {
		return nil, err
	}
	after, _ := m.observe(c.Ctx, p.Name, false)
	return result(st, api.Result("result.service.installed", "name", p.Name, "unit", art.Unit, "phase", after.Phase)), nil
}
