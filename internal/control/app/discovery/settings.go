package discovery

import ds "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"

// The docker source's settings.
const (
	// Cadence is how often the docker source is listed (seconds).
	Cadence ds.Key = "discovery.docker.cadence_seconds"
	// Mode: auto registers a stable object, suggest only lists it, off
	// does nothing automatic (neither registration nor removal).
	Mode ds.Key = "discovery.docker.mode"
	// StableSeconds is how long an object must exist before it is
	// registered (a container that comes and goes is no service).
	StableSeconds ds.Key = "discovery.docker.stable_seconds"
	// ExcludeNames are glob patterns on project and container names
	// discovery leaves alone.
	ExcludeNames ds.Key = "discovery.docker.exclude_names"
	// IncludeStopped lets a stopped object be registered (a finished job,
	// exit 0 with restart no, never is).
	IncludeStopped ds.Key = "discovery.docker.include_stopped"
	// GCGraceMinutes is how long an automatic registration's object may
	// be gone before the registration is removed.
	GCGraceMinutes ds.Key = "discovery.docker.gc_grace_minutes"
)

// Settings declares discovery's settings.
func (m *Module) Settings() ds.Set {
	return ds.Set{Owner: "discovery", Items: []ds.Desc{
		{Key: Mode, Scope: ds.System, Kind: ds.Enum, Values: []string{"auto", "suggest", "off"}, Default: `"auto"`, Category: ds.Operations, Order: 50},
		{Key: StableSeconds, Scope: ds.System, Kind: ds.Int, Min: 0, Max: 3600, Step: 1, Default: "60", Category: ds.Operations, Order: 51},
		{Key: ExcludeNames, Scope: ds.System, Kind: ds.List, Pattern: `[A-Za-z0-9_.*?\[\]-]{1,128}`, MaxItems: 100, Default: "[]", Category: ds.Operations, Order: 52},
		{Key: IncludeStopped, Scope: ds.System, Kind: ds.Bool, Default: "true", Category: ds.Operations, Order: 53},
		{Key: GCGraceMinutes, Scope: ds.System, Kind: ds.Int, Min: 1, Max: 10080, Step: 1, Default: "60", Category: ds.Operations, Order: 54},
		{Key: Cadence, Scope: ds.System, Kind: ds.Int, Min: 5, Max: 3600, Step: 1, Default: "30", Category: ds.Operations, Order: 55},
	}}
}
