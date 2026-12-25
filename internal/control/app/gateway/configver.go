package gateway

import (
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dgw "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/gateway"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/cfgver"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

const gatewayTarget = "gateway"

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

// history lists bounded immutable applied gateway revisions (gateway.history).
func (m *Module) history(c module.TypedCall[api.GatewayHistoryParams]) (any, error) {
	p := c.Params
	if p.Limit < 0 || p.BeforeRevision < 0 {
		return nil, fault.User(fault.Invalid, "err.detail.gateway.invalid_revision", nil, "limit and before_revision must be non-negative")
	}
	var page port.ConfigVersionPage
	if err := m.Store.Read(c.Ctx, func(r Repo) error {
		var err error
		page, err = r.ListConfigVersions(string(cfgver.DomainGateway), gatewayTarget, port.ConfigVersionFilter{
			BeforeRevision: p.BeforeRevision,
			Limit:          p.Limit,
		})
		return err
	}); err != nil {
		return nil, err
	}
	out := api.ConfigHistoryResult{
		Domain:     api.ConfigDomainGateway,
		Target:     gatewayTarget,
		Versions:   make([]api.ConfigVersionInfo, 0, len(page.Versions)),
		Total:      page.Total,
		HasMore:    page.HasMore,
		NextBefore: page.NextBefore,
	}
	for _, v := range page.Versions {
		out.Versions = append(out.Versions, configVersionInfo(v))
	}
	return out, nil
}

// show reads one immutable gateway configuration snapshot (gateway.show).
func (m *Module) show(c module.TypedCall[api.GatewayShowParams]) (any, error) {
	p := c.Params
	if p.Revision < 0 {
		return nil, fault.User(fault.Invalid, "err.detail.gateway.invalid_revision", nil, "revision must be 1 or more (0 or none: the newest)")
	}
	var out api.ConfigVersionResult
	err := m.Store.Read(c.Ctx, func(r Repo) error {
		v, err := r.GetConfigVersion(string(cfgver.DomainGateway), gatewayTarget, p.Revision)
		if err != nil {
			return err
		}
		out = api.ConfigVersionResult{ConfigVersionInfo: configVersionInfo(v), Text: v.Text}
		return nil
	})
	return out, err
}

// preview dry-runs a gateway configuration diff plan (gateway.preview).
func (m *Module) preview(c module.TypedCall[api.GatewayPreviewParams]) (any, error) {
	p := c.Params
	if p.Sites != nil && p.RollbackRevision > 0 {
		return nil, fault.User(fault.Invalid, "err.detail.gateway.invalid_revision", nil, "specify either sites or rollback_revision, not both")
	}
	if p.RollbackRevision < 0 {
		return nil, fault.User(fault.Invalid, "err.detail.gateway.invalid_revision", nil, "rollback_revision must be non-negative")
	}

	var latest port.ConfigVersion
	var hasLatest bool
	var applied []dgw.Site
	var hasApplied bool
	var staged []dgw.Site
	var rollbackVer port.ConfigVersion
	var issues []cfgver.Issue
	var proposedSites []dgw.Site

	if err := m.Store.Read(c.Ctx, func(r Repo) error {
		var err error
		latest, hasLatest, err = r.LatestConfigVersion(string(cfgver.DomainGateway), gatewayTarget, "")
		if err != nil {
			return err
		}
		applied, hasApplied, err = r.Applied()
		if err != nil {
			return err
		}
		switch {
		case p.RollbackRevision > 0:
			rollbackVer, err = r.GetConfigVersion(string(cfgver.DomainGateway), gatewayTarget, p.RollbackRevision)
			if err != nil {
				return err
			}
			proposedSites, err = dgw.ParseCanonical(rollbackVer.Text)
			if err != nil {
				return err
			}
		case p.Sites != nil:
			proposedSites = make([]dgw.Site, 0, len(*p.Sites))
			for _, s := range *p.Sites {
				proposedSites = append(proposedSites, fromAPI(s))
			}
			if err := dgw.ValidateSites(proposedSites); err != nil {
				issues = append(issues, cfgver.Issue{
					Severity: cfgver.SeverityError,
					Code:     "gateway_sites_invalid",
					Message:  err.Error(),
				})
			}
		default:
			staged, err = r.ListSites()
			if err != nil {
				return err
			}
			proposedSites = staged
		}
		// Check referenced certificates exist in ctl.db.
		for _, certName := range certNames(proposedSites) {
			if _, cerr := r.GetCert(certName); cerr != nil {
				issues = append(issues, cfgver.Issue{
					Severity: cfgver.SeverityError,
					Code:     "gateway_cert_missing",
					Message:  fmt.Sprintf("certificate %q is not installed: %v", certName, cerr),
				})
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}

	curRev := latest.Revision
	curSHA := latest.SHA256
	curText := latest.Text
	if !hasLatest {
		if hasApplied {
			curText, _ = cfgver.Sanitize(cfgver.DomainGateway, dgw.CanonicalText(applied))
		} else {
			curText = "[]\n"
		}
	}

	proposedRaw := dgw.CanonicalText(proposedSites)
	sanitizedProposed, redacted := cfgver.Sanitize(cfgver.DomainGateway, proposedRaw)
	proposedSHA := cfgver.Digest(sanitizedProposed)

	// Warn if console upstream route disappears.
	if hasConsoleRoute(applied) && !hasConsoleRoute(proposedSites) {
		issues = append(issues, cfgver.Issue{
			Severity: cfgver.SeverityWarn,
			Code:     "console_route_removed",
			Message:  "proposed gateway configuration removes the console upstream route",
		})
	}

	diff := cfgver.Diff(curText, sanitizedProposed, fmt.Sprintf("a/gateway@r%d", curRev), "b/gateway@proposed")
	risk := cfgver.AssessRisk(cfgver.DomainGateway, curText, sanitizedProposed, diff, issues)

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
		Domain:           api.ConfigDomainGateway,
		Target:           gatewayTarget,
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
	}, nil
}

// rollbackOp restores a historical gateway configuration revision with
// optimistic locking, converges Caddy, syncs gateway_sites, and records a new
// immutable rollback revision (gateway.rollback).
func (m *Module) rollbackOp(c module.TypedCall[api.GatewayRollbackParams]) (any, error) {
	p := c.Params
	if p.TargetRevision <= 0 || p.ExpectRevision < 0 {
		return nil, fault.User(fault.Invalid, "err.detail.gateway.invalid_revision", nil, "target_revision must be >= 1 and expect_revision must be >= 0")
	}
	if err := validate.Text(p.Note, "note", 300); p.Note != "" && err != nil {
		return nil, err
	}
	var targetVer port.ConfigVersion
	if err := m.Store.Read(c.Ctx, func(r Repo) error {
		var err error
		targetVer, err = r.GetConfigVersion(string(cfgver.DomainGateway), gatewayTarget, p.TargetRevision)
		return err
	}); err != nil {
		return nil, err
	}
	sites, err := dgw.ParseCanonical(targetVer.Text)
	if err != nil {
		return nil, err
	}
	g, err := m.current(c.Ctx)
	if err != nil {
		return nil, err
	}
	note := p.Note
	if note == "" {
		note = fmt.Sprintf("rollback to revision %d", p.TargetRevision)
	}
	expRev := p.ExpectRevision
	ctx := port.Detached(c.Ctx)
	if err := m.convergeWithVersion(ctx, g, sites, convergeOpts{
		expectRev: &expRev,
		expectSHA: p.ExpectSHA256,
		source:    api.ConfigSourceRollback,
		author:    c.Caller.User,
		note:      note,
		syncSites: true,
	}); err != nil {
		return nil, err
	}
	m.publish(ctx, api.EventGatewayApplied, "gateway")
	return api.OpResult{Text: api.Result("result.gateway.applied", "n", fmt.Sprint(len(sites)))}, nil
}

func hasConsoleRoute(sites []dgw.Site) bool {
	for _, s := range sites {
		for _, r := range s.Routes {
			if r.Upstream == dgw.ConsoleUpstream {
				return true
			}
		}
	}
	return false
}
