package service

import (
	"errors"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/cfgver"
)

func TestUnitConfigHistoryPreviewApplyAndTOCTOU(t *testing.T) {
	w := newWorld(t)
	s := spec("web")
	s.Runtime.Systemd.Exec.Env = map[string]string{"APP_ENV": "staging-plain-value"}
	w.put(svc.Record{Spec: s, Origin: svc.OriginManaged})

	// 1. Install records immutable revision 1 with plaintext env redacted.
	if _, err := w.call(api.OpServiceInstall, &api.NameParams{Name: "web"}); err != nil {
		t.Fatalf("install: %v", err)
	}
	rawHist, err := w.call(api.OpServiceUnitHistory, &api.ServiceConfigHistoryParams{Name: "web", Limit: 10})
	if err != nil {
		t.Fatalf("unit.history: %v", err)
	}
	hist := rawHist.(api.ConfigHistoryResult)
	if hist.Domain != api.ConfigDomainSystemdUnit || hist.Total != 1 || len(hist.Versions) != 1 || hist.Versions[0].Revision != 1 {
		t.Fatalf("history = %+v", hist)
	}

	rawShow, err := w.call(api.OpServiceUnitShow, &api.ServiceConfigShowParams{Name: "web", Revision: 1})
	if err != nil {
		t.Fatalf("unit.show: %v", err)
	}
	shown := rawShow.(api.ConfigVersionResult)
	if strings.Contains(shown.Text, "staging-plain-value") {
		t.Fatalf("plaintext env leaked into systemd_unit snapshot:\n%s", shown.Text)
	}
	if !strings.Contains(shown.Text, "APP_ENV=<redacted>") {
		t.Fatalf("expected redacted APP_ENV key in snapshot:\n%s", shown.Text)
	}

	// 2. Preview a spec change (ExecStart change => high risk) and verify diff plan.
	proposed := SpecToAPI(s)
	proposed.Runtime.Systemd.Exec.Argv = []string{"bin/web", "--port=9090"}
	rawPlan, err := w.call(api.OpServiceUnitPreview, &api.UnitPreviewParams{Name: "web", Spec: &proposed})
	if err != nil {
		t.Fatalf("unit.preview: %v", err)
	}
	plan := rawPlan.(api.ConfigDiffPlan)
	if !plan.Changed || plan.ExpectedRevision != 1 || plan.ExpectedSHA256 != shown.SHA256 || !plan.Stateless {
		t.Fatalf("plan = %+v", plan)
	}
	if plan.RiskLevel != api.ConfigRiskHigh {
		t.Fatalf("risk = %q, want high; issues=%+v diff=%s", plan.RiskLevel, plan.Issues, plan.UnifiedDiff)
	}
	if strings.Contains(plan.UnifiedDiff, "staging-plain-value") {
		t.Fatalf("plaintext env leaked into unified diff:\n%s", plan.UnifiedDiff)
	}

	// 3. Apply with stale ExpectRevision => TOCTOU conflict rejected before host plan runs.
	if _, err := w.call(api.OpServiceUnitApply, &api.UnitApplyParams{Name: "web", ExpectRevision: 0, ExpectSHA256: shown.SHA256}); !errors.Is(err, fault.Conflict) {
		t.Fatalf("expected fault.Conflict on stale expect_revision, got %v", err)
	}
	if _, err := w.call(api.OpServiceUnitApply, &api.UnitApplyParams{Name: "web", ExpectRevision: 1, ExpectSHA256: "wrong-sha"}); !errors.Is(err, fault.Conflict) {
		t.Fatalf("expected fault.Conflict on stale expect_sha256, got %v", err)
	}

	// 4. Update spec and apply with matching optimistic lock => records revision 2.
	rec := w.record("web")
	rec.Spec.Runtime.Systemd.Exec.Argv = []string{"bin/web", "--port=9090"}
	w.store.services["web"] = rec
	w.mach.obs["web"] = observed("running", rec.ArtifactDigest)
	if _, err := w.call(api.OpServiceUnitApply, &api.UnitApplyParams{Name: "web", ExpectRevision: 1, ExpectSHA256: shown.SHA256, Note: "bump port"}); err != nil {
		t.Fatalf("unit.apply: %v", err)
	}

	// 5. Concurrent second apply using old revision 1 MUST be rejected (TOCTOU).
	if _, err := w.call(api.OpServiceUnitApply, &api.UnitApplyParams{Name: "web", ExpectRevision: 1, ExpectSHA256: shown.SHA256}); !errors.Is(err, fault.Conflict) {
		t.Fatalf("second concurrent apply with revision 1 must fail with Conflict, got %v", err)
	}

	// 6. Preview rollback to revision 1 shows reverse diff.
	rawRb, err := w.call(api.OpServiceUnitPreview, &api.UnitPreviewParams{Name: "web", RollbackRevision: 1})
	if err != nil {
		t.Fatalf("unit.preview rollback: %v", err)
	}
	rbPlan := rawRb.(api.ConfigDiffPlan)
	if !rbPlan.Changed || rbPlan.ExpectedRevision != 2 || !strings.Contains(rbPlan.UnifiedDiff, "--port=9090") {
		t.Fatalf("rollback plan = %+v", rbPlan)
	}
}

func TestComposePreviewSanitizesAndScoresRisk(t *testing.T) {
	w := newWorld(t)
	s := svc.Spec{
		Name: "shop", Home: "/home/ops", Group: "app",
		Runtime: svc.RuntimeSpec{Kind: svc.RuntimeDocker, Docker: &svc.DockerSpec{Project: "shop"}},
	}
	w.put(svc.Record{Spec: s, Origin: svc.OriginAdopted})
	_, _ = w.store.AddConfigVersion(w.newComposeVer("shop", "/home/ops/shop/compose.yaml", "services:\n  api:\n    image: shop:1\n"))

	proposed := "services:\n  api:\n    image: shop:2\n    privileged: true\n    environment:\n      - API_SECRET=do-not-store\n"
	rawPlan, err := w.call(api.OpServiceComposePreview, &api.ComposePreviewParams{
		Name: "shop", Path: "/home/ops/shop/compose.yaml", Text: proposed,
	})
	if err != nil {
		t.Fatalf("compose.preview: %v", err)
	}
	plan := rawPlan.(api.ConfigDiffPlan)
	if !plan.Changed || plan.ExpectedRevision != 1 || plan.RiskLevel != api.ConfigRiskCritical || plan.RedactedLines != 1 {
		t.Fatalf("compose plan = %+v", plan)
	}
	if strings.Contains(plan.UnifiedDiff, "do-not-store") {
		t.Fatalf("compose secret leaked into diff:\n%s", plan.UnifiedDiff)
	}
}

func (w *world) newComposeVer(serviceName, path, text string) (v port.ConfigVersion) {
	clean, _ := cfgver.Sanitize(cfgver.DomainCompose, text)
	return port.ConfigVersion{
		Domain: string(cfgver.DomainCompose), Target: serviceName, Path: path,
		Text: clean, SHA256: cfgver.Digest(clean), Size: len(clean), Source: api.ConfigSourceImport, Author: "alice", CreatedAt: 1,
	}
}
