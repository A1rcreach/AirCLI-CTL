package api

import (
	"encoding/json"
	"reflect"
)

// Extension scopes, effects, dangers and undo kinds (ExtDescriptor).
type ExtScope string

const (
	ExtScopeService ExtScope = "service" // acts on one service's runtime object (params name the service)
	ExtScopeRuntime ExtScope = "runtime" // acts on the runtime itself (its engine's images, its disk use)
)

// ExtEffect is an extension's effect: read or write (never self_service).
type ExtEffect = Effect

const (
	ExtEffectRead  = EffectRead
	ExtEffectWrite = EffectWrite
)

type Danger string

const (
	DangerNormal Danger = "normal"
	DangerHigh   Danger = "high" // held confirmation, admin only
)

type Undo string

const (
	UndoReversible Undo = "reversible"
	UndoFinal      Undo = "final" // the plan holds the step alone (plan.Finality)
)

// ExtDescriptor declares one extension operation: an operation only one
// runtime has (decision of plan-service-abstraction §5). The complete
// set is compiled in (Extensions); each one not PlanOnly is an operation
// of the table (ExtOp names it), and the runtime negotiates only
// whether it is possible now (Capabilities.Ext), never new ones.
type ExtDescriptor struct {
	Runtime string   `json:"runtime"`
	Name    string   `json:"name"` // unique within the runtime: [a-z][a-z0-9_.]*
	Scope   ExtScope `json:"scope"`
	Effect  Effect   `json:"effect"`
	Danger  Danger   `json:"danger,omitempty"` // a write's: normal|high
	Undo    Undo     `json:"undo,omitempty"`   // a write's: reversible|final
	Panel   string   `json:"panel,omitempty"`  // the panel it belongs to (PanelDescriptor.ID)
	// Long: a background task of the host agent, not a plan step: a receipt
	// first, the outcome as an event, the log kept for its operation id.
	Long bool `json:"long,omitempty"`
	// Replaces: the act replaces the object (created, recreated,
	// removed): the service's identity changes with it.
	Replaces bool `json:"replaces,omitempty"`
	// Params are the fields a caller fills, in order (a service-scope
	// extension's name is the service, never listed): what a form
	// offers. Every field of the params type but that name is one.
	Params []ExtParam `json:"params"`
	// Session: an interactive session (exec), not a plan step: its
	// operation streams both ways on its connection (session.go).
	Session bool `json:"session,omitempty"`
	// Raw: a read answering file content as it is (not redacted): a
	// service operation, not a role read.
	Raw bool `json:"raw,omitempty"`
	// PlanOnly: a step airctl's own plans send (a managed container's
	// install), not an operation of its own.
	PlanOnly bool `json:"-"`
	// New returns a pointer to a zero params value; Result is the
	// result type (OpResult for a write).
	New    func() any   `json:"-"`
	Result reflect.Type `json:"-"`
}

// Kinds of an extension's parameter (ExtParam.Kind).
const (
	ExtParamString    = "string"
	ExtParamBool      = "bool"
	ExtParamInt       = "int"
	ExtParamEnum      = "enum"       // one of Values
	ExtParamSecretRef = "secret_ref" // a secret:// reference
	ExtParamList      = "list"       // a list of strings
)

// ExtParam declares one parameter of an extension operation.
type ExtParam struct {
	Name     string `json:"name"` // the params field (its JSON name)
	Kind     string `json:"kind"`
	Required bool   `json:"required"`
	// Values are an enum's choices; Default is the value an omitted
	// field means (nil: none); Min and Max bound an int (inclusive);
	// From says which extension read lists the valid values.
	Values  []string        `json:"values,omitempty"`
	Default any             `json:"default,omitempty"`
	Min     *int64          `json:"min,omitempty"`
	Max     *int64          `json:"max,omitempty"`
	From    *ExtParamSource `json:"from,omitempty"`
}

// ExtParamSource says where a parameter's valid values come from: the
// extension read Read of the same runtime (called for the same service),
// each element of its result's array List, the element's field Field.
type ExtParamSource struct {
	Read  string `json:"read"`
	List  string `json:"list"`
	Field string `json:"field"`
}

// ExtKillSignals are the signals service.ext.docker.kill sends.
var ExtKillSignals = []string{"KILL", "TERM", "INT", "HUP", "QUIT", "USR1", "USR2"}

func bound(n int64) *int64 { return &n }

func withParams(d ExtDescriptor, ps ...ExtParam) ExtDescriptor {
	d.Params = ps
	return d
}

// Op is the operation of the extension: service.ext.<runtime>.<name> or
// runtime.ext.<runtime>.<name>.
func (d ExtDescriptor) Op() Op { return Op(string(d.Scope) + ".ext." + d.Runtime + "." + d.Name) }

// Write reports whether the extension changes something.
func (d ExtDescriptor) Write() bool { return d.Effect == ExtEffectWrite }

// PanelDescriptor declares a runtime's own detail tab: what kind of view
// it is (the frontend knows only these kinds, never a runtime) and the
// extension read that fills it.
type PanelDescriptor struct {
	ID      string `json:"id"`
	Runtime string `json:"runtime"`
	Title   string `json:"title"` // i18n key
	Kind    string `json:"kind"`  // kv|table|logs|terminal|metrics|form
	Read    string `json:"read"`  // the extension read of the same runtime
}

func extRead[P, R any](rt, name string, scope ExtScope, panel string) ExtDescriptor {
	return ExtDescriptor{Runtime: rt, Name: name, Scope: scope, Effect: ExtEffectRead, Panel: panel, New: p[P](), Result: res[R]()}
}

func extWrite[P any](rt, name string, scope ExtScope, danger Danger, undo Undo) ExtDescriptor {
	return ExtDescriptor{Runtime: rt, Name: name, Scope: scope, Effect: ExtEffectWrite, Danger: danger, Undo: undo, New: p[P](), Result: res[OpResult]()}
}

// raw marks a read that answers file content as it is.
func raw(d ExtDescriptor) ExtDescriptor { d.Raw = true; return d }

func replacing(d ExtDescriptor) ExtDescriptor {
	d.Replaces = true
	return d
}

// Docker extension names.
const (
	ExtDockerPause             = "pause"
	ExtDockerUnpause           = "unpause"
	ExtDockerKill              = "kill"
	ExtDockerTop               = "top"
	ExtDockerLogsExport        = "logs.export"
	ExtDockerLogsClear         = "logs.clear"
	ExtDockerRemove            = "remove"
	ExtDockerPurge             = "purge"
	ExtDockerRecreate          = "recreate"
	ExtDockerCreate            = "create"
	ExtDockerDF                = "df"
	ExtDockerImagePull         = "image.pull"
	ExtDockerImageTag          = "image.tag"
	ExtDockerImageRemove       = "image.remove"
	ExtDockerImagePrune        = "image.prune"
	ExtDockerNetworkCreate     = "network.create"
	ExtDockerNetworkRemove     = "network.remove"
	ExtDockerNetworkConnect    = "network.connect"
	ExtDockerNetworkDisconnect = "network.disconnect"
	ExtDockerVolumeCreate      = "volume.create"
	ExtDockerVolumeRemove      = "volume.remove"
	ExtDockerEngineShow        = "engine.show"
	ExtDockerEnginePreview     = "engine.preview"
	ExtDockerEngineSet         = "engine.set"
	ExtDockerExec              = "exec"
)

// engineParams are the fields of the engine configuration (ExtEngineConfig).
var engineParams = []ExtParam{
	{Name: "live_restore", Kind: ExtParamBool, Default: false},
	{Name: "log_driver", Kind: ExtParamEnum, Values: ExtEngineLogDrivers},
	{Name: "log_max_size", Kind: ExtParamString},
	{Name: "log_max_file", Kind: ExtParamInt, Min: bound(1), Max: bound(EngineMaxLogFiles)},
	{Name: "max_concurrent_downloads", Kind: ExtParamInt, Min: bound(1), Max: bound(EngineMaxTransfers)},
	{Name: "max_concurrent_uploads", Kind: ExtParamInt, Min: bound(1), Max: bound(EngineMaxTransfers)},
	{Name: "shutdown_timeout", Kind: ExtParamInt, Min: bound(1), Max: bound(EngineMaxShutdown)},
	{Name: "registry_mirrors", Kind: ExtParamList},
	{Name: "dns", Kind: ExtParamList},
	{Name: "debug", Kind: ExtParamBool, Default: false},
}

// Extensions is the complete set of extension operations.
// KubeMaxReplicas is the most replicas a scale sets (the service layer's
// bound; a stop, not a scale, takes a workload to zero).
const KubeMaxReplicas = 1000

// Kubernetes extension names.
const (
	ExtKubeScale    = "scale"
	ExtKubePods     = "pods"
	ExtKubeRelated  = "related"
	ExtKubeHPA      = "hpa"
	ExtKubeHistory  = "history"
	ExtKubeRollback = "rollout.undo"
)

var Extensions = []ExtDescriptor{
	extWrite[ExtServiceParams]("docker", ExtDockerPause, ExtScopeService, DangerNormal, UndoReversible),
	extWrite[ExtServiceParams]("docker", ExtDockerUnpause, ExtScopeService, DangerNormal, UndoReversible),
	withParams(extWrite[ExtKillParams]("docker", ExtDockerKill, ExtScopeService, DangerNormal, UndoFinal),
		ExtParam{Name: "signal", Kind: ExtParamEnum, Values: ExtKillSignals, Default: "KILL"}),
	extRead[ExtServiceParams, ExtTopResult]("docker", ExtDockerTop, ExtScopeService, "docker.top"),
	{Runtime: "docker", Name: ExtDockerExec, Scope: ExtScopeService, Effect: ExtEffectWrite, Danger: DangerHigh, Session: true, Panel: "docker.terminal",
		New: p[ExecParams](), Result: res[ExecFrame](),
		Params: []ExtParam{{Name: "cmd", Kind: ExtParamList, Required: true}, {Name: "user", Kind: ExtParamString}, {Name: "tty", Kind: ExtParamBool, Default: true},
			{Name: "rows", Kind: ExtParamInt, Min: bound(1), Max: bound(ExecMaxSize)}, {Name: "cols", Kind: ExtParamInt, Min: bound(1), Max: bound(ExecMaxSize)}}},
	extRead[ExtServiceParams, ExtLogsExportResult]("docker", ExtDockerLogsExport, ExtScopeService, "docker.logs"),
	extRead[ExtServiceParams, ExtComposeShowResult]("docker", ExtDockerComposeShow, ExtScopeService, "docker.compose"),
	raw(extRead[ExtServiceParams, ExtComposeFilesResult]("docker", ExtDockerComposeFiles, ExtScopeService, "")),
	{Runtime: "docker", Name: ExtDockerComposeWrite, Scope: ExtScopeService, Effect: ExtEffectWrite, Danger: DangerNormal, Undo: UndoReversible,
		PlanOnly: true, New: p[ExtComposeWriteParams](), Result: res[OpResult]()},
	extWrite[ExtServiceParams]("docker", ExtDockerComposeRebuild, ExtScopeService, DangerNormal, UndoFinal),
	extWrite[ExtServiceParams]("docker", ExtDockerComposePull, ExtScopeService, DangerNormal, UndoFinal),
	extWrite[ExtServiceParams]("docker", ExtDockerComposeUp, ExtScopeService, DangerNormal, UndoFinal),
	extWrite[ExtServiceParams]("docker", ExtDockerComposeDown, ExtScopeService, DangerNormal, UndoFinal),
	withParams(extWrite[ExtKubeScaleParams]("kube", ExtKubeScale, ExtScopeService, DangerNormal, UndoReversible),
		ExtParam{Name: "replicas", Kind: ExtParamInt, Required: true, Min: bound(1), Max: bound(KubeMaxReplicas)}),
	extRead[ExtServiceParams, ExtKubePodsResult]("kube", ExtKubePods, ExtScopeService, "kube.pods"),
	extRead[ExtServiceParams, ExtKubeRelatedResult]("kube", ExtKubeRelated, ExtScopeService, "kube.related"),
	extRead[ExtServiceParams, ExtKubeHPAResult]("kube", ExtKubeHPA, ExtScopeService, "kube.hpa"),
	extRead[ExtServiceParams, ExtKubeHistoryResult]("kube", ExtKubeHistory, ExtScopeService, "kube.history"),
	withParams(extWrite[ExtKubeRollbackParams]("kube", ExtKubeRollback, ExtScopeService, DangerHigh, UndoFinal),
		ExtParam{Name: "revision", Kind: ExtParamInt, Required: true, Min: bound(1),
			From: &ExtParamSource{Read: ExtKubeHistory, List: "revisions", Field: "revision"}}),
	{Runtime: "docker", Name: ExtDockerBackup, Scope: ExtScopeService, Effect: ExtEffectWrite, Danger: DangerNormal, Undo: UndoReversible,
		PlanOnly: true, New: p[ExtBackupParams](), Result: res[OpResult]()},
	{Runtime: "docker", Name: ExtDockerRestore, Scope: ExtScopeService, Effect: ExtEffectWrite, Danger: DangerHigh, Undo: UndoReversible,
		PlanOnly: true, New: p[ExtBackupParams](), Result: res[OpResult]()},
	extRead[ExtServiceParams, ExtBackupsResult]("docker", ExtDockerBackups, ExtScopeService, ""),
	extRead[ExtServiceParams, ExtImageCheckResult]("docker", ExtDockerImageCheck, ExtScopeService, ""),
	extWrite[ExtServiceParams]("docker", ExtDockerLogsClear, ExtScopeService, DangerNormal, UndoFinal),
	withParams(replacing(extWrite[ExtRemoveParams]("docker", ExtDockerRemove, ExtScopeService, DangerNormal, UndoFinal)),
		ExtParam{Name: "force", Kind: ExtParamBool, Default: false}),
	withParams(replacing(extWrite[ExtRemoveParams]("docker", ExtDockerPurge, ExtScopeService, DangerHigh, UndoFinal)),
		ExtParam{Name: "force", Kind: ExtParamBool, Default: false}),
	withParams(replacing(extWrite[ExtRecreateParams]("docker", ExtDockerRecreate, ExtScopeService, DangerNormal, UndoFinal)),
		ExtParam{Name: "image", Kind: ExtParamString}),
	{Runtime: "docker", Name: ExtDockerCreate, Scope: ExtScopeService, Effect: ExtEffectWrite, Danger: DangerNormal, Undo: UndoReversible,
		Replaces: true, PlanOnly: true, New: p[DockerCreate](), Result: res[OpResult]()},
	extRead[Empty, ExtDFResult]("docker", ExtDockerDF, ExtScopeRuntime, "docker.disk"),
	{Runtime: "docker", Name: ExtDockerImagePull, Scope: ExtScopeRuntime, Effect: ExtEffectWrite, Danger: DangerNormal, Long: true,
		New: p[ExtImagePullParams](), Result: res[OpResult](),
		Params: []ExtParam{{Name: "image", Kind: ExtParamString, Required: true}, {Name: "auth", Kind: ExtParamSecretRef}}},
	withParams(extWrite[ExtImageTagParams]("docker", ExtDockerImageTag, ExtScopeRuntime, DangerNormal, UndoReversible),
		ExtParam{Name: "image", Kind: ExtParamString, Required: true}, ExtParam{Name: "tag", Kind: ExtParamString, Required: true}),
	withParams(extWrite[ExtImageRemoveParams]("docker", ExtDockerImageRemove, ExtScopeRuntime, DangerHigh, UndoFinal),
		ExtParam{Name: "image", Kind: ExtParamString, Required: true}, ExtParam{Name: "force", Kind: ExtParamBool, Default: false}),
	extWrite[Empty]("docker", ExtDockerImagePrune, ExtScopeRuntime, DangerHigh, UndoFinal),
	withParams(extWrite[ExtNetworkCreateParams]("docker", ExtDockerNetworkCreate, ExtScopeRuntime, DangerNormal, UndoReversible),
		ExtParam{Name: "network", Kind: ExtParamString, Required: true}, ExtParam{Name: "driver", Kind: ExtParamEnum, Values: ExtNetworkDrivers, Default: "bridge"},
		ExtParam{Name: "internal", Kind: ExtParamBool, Default: false}, ExtParam{Name: "subnet", Kind: ExtParamString},
		ExtParam{Name: "gateway", Kind: ExtParamString}, ExtParam{Name: "parent", Kind: ExtParamString}),
	withParams(extWrite[ExtNetworkParams]("docker", ExtDockerNetworkRemove, ExtScopeRuntime, DangerNormal, UndoFinal),
		ExtParam{Name: "network", Kind: ExtParamString, Required: true}),
	withParams(extWrite[ExtNetworkConnectParams]("docker", ExtDockerNetworkConnect, ExtScopeService, DangerNormal, UndoReversible),
		ExtParam{Name: "network", Kind: ExtParamString, Required: true}, ExtParam{Name: "aliases", Kind: ExtParamList}),
	withParams(extWrite[ExtNetworkDisconnectParams]("docker", ExtDockerNetworkDisconnect, ExtScopeService, DangerNormal, UndoReversible),
		ExtParam{Name: "network", Kind: ExtParamString, Required: true}),
	withParams(extWrite[ExtVolumeParams]("docker", ExtDockerVolumeCreate, ExtScopeRuntime, DangerNormal, UndoReversible),
		ExtParam{Name: "volume", Kind: ExtParamString, Required: true}),
	withParams(extWrite[ExtVolumeParams]("docker", ExtDockerVolumeRemove, ExtScopeRuntime, DangerHigh, UndoFinal),
		ExtParam{Name: "volume", Kind: ExtParamString, Required: true}),
	extRead[Empty, ExtEngineShowResult]("docker", ExtDockerEngineShow, ExtScopeRuntime, "docker.engine"),
	withParams(extRead[ExtEngineConfig, ExtEnginePreviewResult]("docker", ExtDockerEnginePreview, ExtScopeRuntime, ""), engineParams...),
	withParams(extWrite[ExtEngineConfig]("docker", ExtDockerEngineSet, ExtScopeRuntime, DangerHigh, UndoReversible), engineParams...),
}

// Panels is the complete set of runtime panels.
var Panels = []PanelDescriptor{
	{ID: "docker.top", Runtime: "docker", Title: "panel.docker.top", Kind: "table", Read: ExtDockerTop},
	{ID: "docker.terminal", Runtime: "docker", Title: "panel.docker.terminal", Kind: "terminal", Read: ExtDockerExec},
	{ID: "docker.logs", Runtime: "docker", Title: "panel.docker.logs", Kind: "logs", Read: ExtDockerLogsExport},
	{ID: "docker.compose", Runtime: "docker", Title: "panel.docker.compose", Kind: "table", Read: ExtDockerComposeShow},
	{ID: "docker.disk", Runtime: "docker", Title: "panel.docker.disk", Kind: "kv", Read: ExtDockerDF},
	{ID: "docker.engine", Runtime: "docker", Title: "panel.docker.engine", Kind: "kv", Read: ExtDockerEngineShow},
	{ID: "kube.pods", Runtime: "kube", Title: "panel.kube.pods", Kind: "table", Read: ExtKubePods},
	{ID: "kube.related", Runtime: "kube", Title: "panel.kube.related", Kind: "table", Read: ExtKubeRelated},
	{ID: "kube.hpa", Runtime: "kube", Title: "panel.kube.hpa", Kind: "kv", Read: ExtKubeHPA},
	{ID: "kube.history", Runtime: "kube", Title: "panel.kube.history", Kind: "table", Read: ExtKubeHistory},
}

// Extension returns the descriptor of runtime rt's extension name.
func Extension(rt, name string) (ExtDescriptor, bool) {
	for _, d := range Extensions {
		if d.Runtime == rt && d.Name == name {
			return d, true
		}
	}
	return ExtDescriptor{}, false
}

// ExtensionOf returns the descriptor whose operation is op.
func ExtensionOf(op Op) (ExtDescriptor, bool) {
	for _, d := range Extensions {
		if !d.PlanOnly && d.Op() == op {
			return d, true
		}
	}
	return ExtDescriptor{}, false
}

// RuntimePanels lists the panels of runtime rt's services: those a
// service-scope read of rt fills.
func RuntimePanels(rt string) []string {
	out := []string{}
	for _, pd := range Panels {
		if d, ok := Extension(pd.Runtime, pd.Read); ok && pd.Runtime == rt && d.Scope == ExtScopeService {
			out = append(out, pd.ID)
		}
	}
	return out
}

// withExtensions is the operation table with an operation per extension
// added: the params and result types of its descriptor; a service-scope
// one acts on the service its params name.
func withExtensions(ops map[Op]Spec) map[Op]Spec {
	for _, d := range Extensions {
		if d.PlanOnly {
			continue
		}
		s := Spec{New: d.New, Result: d.Result, Resource: Target{Kind: ResourceSystem}, Stream: d.Session, Session: d.Session}
		if d.Scope == ExtScopeService {
			s.Resource = Target{Kind: ResourceService, Field: "name"}
		}
		if _, dup := ops[d.Op()]; dup {
			panic("api: extension operation declared twice: " + string(d.Op()))
		}
		ops[d.Op()] = s
	}
	return ops
}

// ExtServiceParams names the service a service-scope extension acts on.
type ExtServiceParams struct {
	Name string `json:"name"`
}

// ExtKillParams: the signal sent to the container's main process
// (KILL when empty; one of ExtKillSignals).
type ExtKillParams struct {
	Name   string `json:"name"`
	Signal string `json:"signal,omitempty"`
}

// ExtRemoveParams removes the container; Force removes a running one
// (the engine kills it first). remove keeps every volume;
// purge also removes its anonymous volumes (named volumes are
// never removed).
type ExtRemoveParams struct {
	Name  string `json:"name"`
	Force bool   `json:"force,omitempty"`
}

// ExtRecreateParams recreates the container from its own configuration,
// on Image when set (an upgrade; the image must be on the host already:
// runtime.ext.docker.image.pull).
type ExtRecreateParams struct {
	Name  string `json:"name"`
	Image string `json:"image,omitempty"`
}

// ExtTopResult is the container's processes as the engine lists them.
type ExtTopResult struct {
	Titles    []string   `json:"titles"`
	Processes [][]string `json:"processes"`
}

// ExtLogsExportResult is the container's whole log (stdout and stderr,
// control characters removed), cut at the size limit (Cut).
type ExtLogsExportResult struct {
	Text string `json:"text"`
	Cut  bool   `json:"cut"`
}

// ExtDFResult is the engine's disk use by kind (GET /system/df).
type ExtDFResult struct {
	Images     ExtDiskUse `json:"images"`
	Containers ExtDiskUse `json:"containers"`
	Volumes    ExtDiskUse `json:"volumes"`
	BuildCache ExtDiskUse `json:"build_cache"`
}

// ExtDiskUse is one kind's count, how many are in use, total size and
// what removing the unused would reclaim (bytes).
type ExtDiskUse struct {
	Count       int   `json:"count"`
	Active      int   `json:"active"`
	Size        int64 `json:"size"`
	Reclaimable int64 `json:"reclaimable"`
}

// ExtImagePullParams pulls an image; Auth is the secret:// reference of
// the registry credential ("user:password"), handed to the engine for
// this pull only.
type ExtImagePullParams struct {
	Image string `json:"image"`
	Auth  string `json:"auth,omitempty"`
}

// ExtImageTagParams tags image (a name or an ID) as tag (repository:tag).
type ExtImageTagParams struct {
	Image string `json:"image"`
	Tag   string `json:"tag"`
}

// ExtImageRemoveParams removes an image (a name: that tag; an ID: the
// image); Force removes it from containers' use too.
type ExtImageRemoveParams struct {
	Image string `json:"image"`
	Force bool   `json:"force,omitempty"`
}

// DockerCreate is the container a managed Docker service's install
// creates and starts (the plan-only extension create): rendered from
// the contract by the control service.
type DockerCreate struct {
	Container string            `json:"container"`
	Image     string            `json:"image"`
	Command   []string          `json:"command"`
	Env       []string          `json:"env"` // NAME=value
	User      string            `json:"user,omitempty"`
	Ports     []DockerPortSpec  `json:"ports"`
	Mounts    []DockerMountSpec `json:"mounts"`
	Restart   string            `json:"restart"`
	Labels    map[string]string `json:"labels"`
}

// ExtCall is one extension call on the link: a read (state.ext) or a
// long task (ext.start). Service names the service of a service-scope
// extension ("" for a runtime-scope one).
type ExtCall struct {
	Runtime string          `json:"runtime"`
	Name    string          `json:"name"`
	Service string          `json:"service,omitempty"`
	Params  json.RawMessage `json:"params"`
	// Credential is the sealed credential a long task may use (the
	// registry credential of a pull): the secret's name and version,
	// whose file the host agent opens for the task alone.
	Credential *SecretVersion `json:"credential,omitempty"`
}

// SecretVersion names one version of a secret.
type SecretVersion struct {
	Name    string `json:"name"`
	Version int    `json:"version"`
}

// ExtAnswer is an extension read's result (the descriptor's Result type,
// as JSON).
type ExtAnswer struct {
	Result json.RawMessage `json:"result"`
}

// ExtStep is the payload of a service.ext plan step (Target the service,
// or the runtime for a runtime-scope extension; Expect the service
// object's identity).
type ExtStep struct {
	Runtime string          `json:"runtime"`
	Name    string          `json:"name"`
	Params  json.RawMessage `json:"params"`
}

// ExtTaskParams names a long task by its receipt's operation id.
type ExtTaskParams struct {
	OpID string `json:"op_id"`
}

// Long task states.
const (
	TaskRunning = "running"
	TaskDone    = "done"
	TaskFailed  = "failed"
)

// ExtTaskResult is a long task's state and its log so far.
type ExtTaskResult struct {
	State string   `json:"state"`
	Log   []string `json:"log"`
	Error string   `json:"error,omitempty"`
}

// ExtKubeScaleParams sets a Deployment's or StatefulSet's replicas (the
// contract's replicas follow: a start restores them).
type ExtKubeScaleParams struct {
	Name     string `json:"name"`
	Replicas int    `json:"replicas"`
}

// ExtKubeRollbackParams returns a Deployment to the pod template of
// revision Revision (history lists them; kubectl rollout undo
// --to-revision).
type ExtKubeRollbackParams struct {
	Name     string `json:"name"`
	Revision int64  `json:"revision"`
}

// ExtKubePodsResult is the workload's pods.
type ExtKubePodsResult struct {
	Pods []KubePod `json:"pods"`
}

// ExtKubeRelatedResult is what belongs with the workload, by name, read
// only: the Services selecting its pods, the Ingresses routing to those,
// and the ConfigMaps and Secrets its pod template refers to (a Secret's
// name only, never its data).
type ExtKubeRelatedResult struct {
	Services   []KubeRelated `json:"services"`
	Ingresses  []KubeRelated `json:"ingresses"`
	ConfigMaps []KubeRelated `json:"config_maps"`
	Secrets    []KubeRelated `json:"secrets"`
}

// KubeRelated is one related resource: its name and a one-line detail
// (a Service's type and ports, an Ingress's hosts and paths, where the
// template uses a ConfigMap or Secret).
type KubeRelated struct {
	Name   string `json:"name"`
	Detail string `json:"detail"`
}

// ExtKubeHPAResult is the HorizontalPodAutoscaler that sets the
// workload's replicas (Name "" = none).
type ExtKubeHPAResult struct {
	Name    string `json:"name"`
	Min     int    `json:"min"`
	Max     int    `json:"max"`
	Current int    `json:"current"`
	Desired int    `json:"desired"`
}

// ExtKubeHistoryResult is the workload's revisions, newest first.
type ExtKubeHistoryResult struct {
	Revisions []KubeRevision `json:"revisions"`
}

// KubeRevision is one revision: its number, its images, when it was made
// and whether it is the one running.
type KubeRevision struct {
	Revision int64    `json:"revision"`
	Images   []string `json:"images"`
	Created  string   `json:"created"`
	Current  bool     `json:"current"`
}
