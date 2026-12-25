package wiring

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/telemetry"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/hostcap"
	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

// hostCapExempt lists runtime.*, service.*, and backup.* operations that
// intentionally do not declare OpDef.HostCap, together with the architectural
// reason. Every other runtime.*, service.*, and backup.* operation must declare
// OpDef.HostCap so host-engine readiness is enforced declaratively by the
// dispatcher rather than by hand-written checks scattered across handlers.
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
	api.OpServiceComposePreview:  "dry-runs compose diff plan against control-plane store",
	api.OpServiceUnitHistory:     "reads systemd unit version history from control-plane store",
	api.OpServiceUnitShow:        "reads systemd unit version text from control-plane store",
	api.OpServiceUnitPreview:     "dry-runs systemd unit diff plan against control-plane store",
	api.OpServiceMonitorAlerts:   "reads monitor alert history from control-plane store",
	api.OpServiceMonitorCatalog:  "reads static monitor metric catalog",
	api.OpServiceMonitorFindings: "reads monitor findings from control-plane store",
	api.OpServiceMonitorQuery:    "queries stored monitor time-series samples",

	// Backup control-plane / BlobStore operations (pure Go, no local runtime engine required)
	api.OpBackupStatus:              "reads control-plane backup status summary",
	api.OpBackupTargetList:          "lists backup target records from control-plane store",
	api.OpBackupTargetShow:          "reads backup target record from control-plane store",
	api.OpBackupTargetCreate:        "writes backup target record to control-plane store",
	api.OpBackupTargetUpdate:        "updates backup target record in control-plane store",
	api.OpBackupTargetDelete:        "deletes backup target record from control-plane store",
	api.OpBackupTargetProbe:         "probes external/local BlobStore connectivity without runtime engine",
	api.OpBackupRecoveryKeyStatus:   "reads offline recovery key status from control-plane store",
	api.OpBackupRecoveryKeyInit:     "initiates offline recovery key ceremony in control-plane",
	api.OpBackupRecoveryKeyRotate:   "initiates offline recovery key rotation ceremony in control-plane",
	api.OpBackupRecoveryKeyConfirm:  "confirms offline recovery key ceremony in control-plane store",
	api.OpBackupPolicyList:          "lists backup policy records from control-plane store",
	api.OpBackupPolicyShow:          "reads backup policy record from control-plane store",
	api.OpBackupPolicyCreate:        "writes backup policy record to control-plane store",
	api.OpBackupPolicyUpdate:        "updates backup policy record in control-plane store",
	api.OpBackupPolicyEnable:        "enables backup policy in control-plane store",
	api.OpBackupPolicyDisable:       "disables backup policy in control-plane store",
	api.OpBackupPolicyDelete:        "deletes backup policy record from control-plane store",
	api.OpBackupPolicyPreview:       "computes pure schedule/retention preview without runtime engine",
	api.OpBackupRunCancel:           "cancels an in-flight backup run in control-plane",
	api.OpBackupRunList:             "lists backup run history from control-plane store",
	api.OpBackupRunShow:             "reads backup run record from control-plane store",
	api.OpBackupSnapshotList:        "lists backup snapshot records from control-plane store",
	api.OpBackupSnapshotShow:        "reads backup snapshot record from control-plane store",
	api.OpBackupSnapshotVerify:      "verifies ACBK ciphertext & manifest integrity via BlobStore",
	api.OpBackupSnapshotPin:         "pins backup snapshot in control-plane store",
	api.OpBackupSnapshotUnpin:       "unpins backup snapshot in control-plane store",
	api.OpBackupSnapshotDelete:      "deletes snapshot blob/manifest via BlobStore and records tombstone",
	api.OpBackupSnapshotDrillReport: "records offline restore drill result in control-plane store",
}

func TestHostCapGuard(t *testing.T) {
	app, err := Build(Deps{LoginDecoy: "test"})
	if err != nil {
		t.Fatal(err)
	}

	for op, def := range app.Dispatcher.Ops {
		name := string(op)
		if !strings.HasPrefix(name, "runtime.") && !strings.HasPrefix(name, "service.") && !strings.HasPrefix(name, "backup.") {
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

type stubRuntimeDaemon struct {
	Daemon
	runtimes map[string]api.RuntimeStatus
}

func (s stubRuntimeDaemon) Runtimes(context.Context) (api.RuntimeListResult, error) {
	return api.RuntimeListResult{Runtimes: s.runtimes}, nil
}

// TestHostCapCatalogMultiDomainAndWiredProbers guards that:
//  1. DefaultCatalog() carries more than one capability domain (runtime + telemetry),
//     proving open-namespace extensibility without core special-casing.
//  2. Every descriptor declared in DefaultCatalog() is genuinely probed by the
//     wired CompositeHostCapabilitySource shared between Dispatcher and Node.
//  3. CompositeHostCapabilitySource fails closed on overlapping prober kinds.
func TestHostCapCatalogMultiDomainAndWiredProbers(t *testing.T) {
	cat := hostcap.DefaultCatalog()
	domains := map[hostcap.Domain]int{}
	for _, d := range cat.Descriptors() {
		domains[d.Domain]++
	}
	if len(domains) < 2 || domains[hostcap.DomainRuntime] == 0 || domains[hostcap.DomainTelemetry] == 0 {
		t.Fatalf("DefaultCatalog must declare both runtime and telemetry domains, got %+v", domains)
	}

	clk := hostfake.NewClock(time.Unix(1_700_000_000, 0))
	daemon := stubRuntimeDaemon{
		runtimes: map[string]api.RuntimeStatus{
			runtimes.Systemd: {State: hostcap.StateReady, Version: "256"},
			runtimes.Docker:  {State: hostcap.StateStopped},
			runtimes.Kube:    {State: hostcap.StateNotInstalled},
		},
	}
	app, err := Build(Deps{
		LoginDecoy: "test",
		Clock:      clk,
		Daemon:     daemon,
		RunHostMetrics: func(ctx context.Context, _ time.Duration, _ func([]byte) error) error {
			<-ctx.Done()
			return ctx.Err()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if app.Dispatcher.HostCaps == nil {
		t.Fatal("Dispatcher.HostCaps must be wired")
	}

	// Ingest a fresh local Sentinel sample so telemetry.sentinel observes ready.
	cpu := 18.0
	raw, _ := json.Marshal(api.NodeTelemetryFast{CPUPercent: &cpu})
	app.Telemetry.IngestEnvelope(api.HostMetricsEnvelope{
		NodeID: telemetry.LocalNodeID,
		Kind:   "fast",
		TS:     clk.Now().Unix(),
		Data:   raw,
	})

	snap, err := app.Dispatcher.HostCaps.HostCapabilities(context.Background())
	if err != nil {
		t.Fatalf("HostCapabilities: %v", err)
	}
	if len(snap.Capabilities) != len(cat.Descriptors()) {
		t.Fatalf("probed %d capabilities, want %d (%+v)", len(snap.Capabilities), len(cat.Descriptors()), snap.Capabilities)
	}
	tel, ok := hostcap.OfKind(snap, hostcap.TelemetrySentinel)
	if !ok || tel.State != hostcap.StateReady {
		t.Fatalf("wired telemetry.sentinel=%+v ok=%v want ready", tel, ok)
	}
	if err := cat.RequireReady(snap, hostcap.TelemetrySentinel); err != nil {
		t.Fatalf("RequireReady(telemetry.sentinel): %v", err)
	}
	if err := cat.RequireReady(snap, runtimes.Systemd); err != nil {
		t.Fatalf("RequireReady(systemd): %v", err)
	}

	// Overlapping probers must fail closed.
	dup := module.CompositeHostCapabilitySource{
		Probers: []module.HostCapabilityProber{
			module.HostCapabilityProberFunc(func(context.Context) (map[string]hostcap.Probe, error) {
				return map[string]hostcap.Probe{hostcap.TelemetrySentinel: {State: hostcap.StateReady}}, nil
			}),
			module.HostCapabilityProberFunc(func(context.Context) (map[string]hostcap.Probe, error) {
				return map[string]hostcap.Probe{hostcap.TelemetrySentinel: {State: hostcap.StateStopped}}, nil
			}),
		},
	}
	if _, err := dup.HostCapabilities(context.Background()); err == nil {
		t.Fatal("CompositeHostCapabilitySource must fail closed on duplicate kind")
	}
}
