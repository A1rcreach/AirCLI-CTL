package wiring

import (
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// hostCapExempt lists runtime.* and service.* operations that intentionally do
// not declare OpDef.HostCap, together with the architectural reason.
// Every other runtime.* and service.* operation must declare OpDef.HostCap so
// host-engine readiness is enforced declaratively by the dispatcher rather than
// by hand-written checks scattered across handlers.
var hostCapExempt = map[api.Op]string{
	// Runtime probing & engine startup itself
	api.OpRuntimeList:    "is the live host-capability probe itself",
	api.OpRuntimeStart:   "starts a stopped runtime engine; must run when state is stopped",
	api.OpRuntimeExtTask: "reads an async extension task receipt by id without targeting a specific runtime",

	// Control-plane record / desired-state / grant writes (no live engine execution required)
	api.OpServiceCreate:           "writes control-plane service record only",
	api.OpServiceUpdate:           "writes control-plane service spec only",
	api.OpServiceDesiredStateSet:  "updates desired state record only",
	api.OpServiceDelete:           "removes control-plane service record",
	api.OpServiceAdopt:            "adopts an existing host object into a control-plane record",
	api.OpServiceRegister:         "registers an external service for supervision",
	api.OpServiceRunAsGrant:       "grants run-as privilege in control-plane store",
	api.OpServiceRunAsRevoke:      "revokes run-as privilege in control-plane store",
	api.OpServiceSandboxGrant:     "grants sandbox privilege in control-plane store",
	api.OpServiceSandboxRevoke:    "revokes sandbox privilege in control-plane store",
	api.OpServiceDiscoverySync:    "internal discovery record sync in control-plane store",
	api.OpServiceDiscoveryPending: "reads pending discovery records from store",
	api.OpServiceDiscoveryIgnore:  "marks discovery object ignored in store",
	api.OpServiceDiscoveryRun:     "iterates multi-source discovery; sources degrade independently",

	// Read / observation views (degrade gracefully when an engine is stopped or absent)
	api.OpServiceList:            "directory listing degrades per-service observation",
	api.OpServiceShow:            "reads service record and degrades live observation",
	api.OpServiceExport:          "exports control-plane service spec",
	api.OpServiceStatus:          "observes service state and reports engine unavailability",
	api.OpServiceLogs:            "reads service logs or reports engine unavailability",
	api.OpServiceStats:           "reads service stats or reports engine unavailability",
	api.OpServiceCandidates:      "lists host candidates across available runtimes",
	api.OpServiceBuiltinList:     "lists static builtin service definitions",
	api.OpServiceUnit:            "renders/reads unit artifact preview",
	api.OpServiceTemplateList:    "lists static service templates",
	api.OpServiceComposeHistory:  "reads compose version history from control-plane store",
	api.OpServiceComposeShow:     "reads compose version text from control-plane store",
	api.OpServiceMonitorAlerts:   "reads monitor alert history from control-plane store",
	api.OpServiceMonitorCatalog:  "reads static monitor metric catalog",
	api.OpServiceMonitorFindings: "reads monitor findings from control-plane store",
	api.OpServiceMonitorQuery:    "queries stored monitor time-series samples",
}

func TestHostCapGuard(t *testing.T) {
	app, err := Build(Deps{LoginDecoy: "test"})
	if err != nil {
		t.Fatal(err)
	}

	for op, def := range app.Dispatcher.Ops {
		name := string(op)
		if !strings.HasPrefix(name, "runtime.") && !strings.HasPrefix(name, "service.") {
			continue
		}
		reason, exempt := hostCapExempt[op]
		if exempt {
			if strings.TrimSpace(reason) == "" {
				t.Errorf("op %s is in hostCapExempt without a reason", op)
			}
			if def.HostCap != nil {
				t.Errorf("op %s is in hostCapExempt (%q) but also declares OpDef.HostCap; remove it from hostCapExempt", op, reason)
			}
			continue
		}
		if def.HostCap == nil {
			t.Errorf("op %s must declare OpDef.HostCap (or be explicitly justified in hostCapExempt)", op)
		}
	}

	for op := range hostCapExempt {
		if _, ok := app.Dispatcher.Ops[op]; !ok {
			t.Errorf("hostCapExempt contains unregistered op %s; remove stale exemption", op)
		}
	}
}
