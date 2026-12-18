package service

import (
	"slices"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
)

// Every runtime of the table has complete traits, and no trait names a
// runtime the table does not know.
func TestTraitsCoverTheRuntimeTable(t *testing.T) {
	var kinds []string
	for _, tr := range AllTraits() {
		kinds = append(kinds, string(tr.Kind))
		if tr.set == nil || tr.checkRef == nil || tr.check == nil || tr.normalize == nil || tr.identity == nil || tr.dirs == nil || tr.program == nil {
			t.Errorf("%s: incomplete traits", tr.Kind)
		}
	}
	if !slices.Equal(kinds, runtimes.Kinds()) {
		t.Fatalf("traits %v, runtime table %v", kinds, runtimes.Kinds())
	}
	for _, k := range runtimes.Kinds() {
		if _, ok := Traits(RuntimeKind(k)); !ok {
			t.Errorf("%s has no traits", k)
		}
	}
}

// The branch of Kind and no other is set; an unknown runtime names the
// table's kinds.
func TestRuntimeBranchExclusive(t *testing.T) {
	ok := RuntimeSpec{Kind: RuntimeDocker, Docker: &DockerSpec{Container: "web", Restart: "no"}}
	if err := ok.validate(); err != nil {
		t.Fatal(err)
	}
	both := RuntimeSpec{Kind: RuntimeDocker, Docker: &DockerSpec{}, Systemd: &SystemdSpec{}}
	if err := both.validate(); err == nil || !strings.Contains(err.Error(), "docker part only") {
		t.Fatalf("%v", err)
	}
	none := RuntimeSpec{Kind: RuntimeDocker}
	if err := none.validate(); err == nil {
		t.Fatal("a docker service without its part")
	}
	if err := (RuntimeSpec{Kind: "nomad"}).validate(); err == nil || !strings.Contains(err.Error(), "systemd|docker") {
		t.Fatalf("%v", err)
	}
}

// Traits answer the runtime-independent rules: the service directory,
// the enabled state, the artifact, the identity and what a registration
// carries.
func TestTraitsRules(t *testing.T) {
	sd, _ := Traits(RuntimeSystemd)
	dk, _ := Traits(RuntimeDocker)
	if !sd.NeedsHome(OriginAdopted) || dk.NeedsHome(OriginAdopted) || !dk.NeedsHome(OriginManaged) || sd.NeedsHome(OriginRegistered) {
		t.Fatal("needs home")
	}
	if !sd.EnabledRequired(OriginManaged) || sd.EnabledRequired(OriginRegistered) || dk.EnabledRequired(OriginManaged) {
		t.Fatal("enabled")
	}
	if !sd.Renders(OriginAdopted) || sd.Renders(OriginRegistered) || dk.Renders(OriginManaged) {
		t.Fatal("renders")
	}
	s := managed()
	s.Runtime.Systemd.Unit.ReadWritePaths = []string{"data/db"}
	s.Runtime.Systemd.Exec.WorkingDir = "app"
	if got := sd.RegistrationDirs(s, OriginManaged); !slices.Equal(got, []string{"app", "data", "data/db"}) {
		t.Fatalf("%v", got)
	}
	if got := sd.Program(s, OriginManaged, "/aircreach/teams/apps/x/web"); got != "/aircreach/teams/apps/x/web/bin/web" {
		t.Fatal(got)
	}
	if got := sd.Program(s, OriginRegistered, "/d"); got != "" {
		t.Fatal(got)
	}
	c := Spec{Name: "c", Runtime: RuntimeSpec{Kind: RuntimeDocker, Docker: &DockerSpec{Container: "c", ID: "abc",
		Mounts: []DockerMount{{Type: "bind", Source: "data"}, {Type: "volume", Source: "v"}}}}}
	if c.Identity() != "abc" || !slices.Equal(dk.RegistrationDirs(c, OriginManaged), []string{"data"}) || len(dk.RegistrationDirs(c, OriginRegistered)) != 0 {
		t.Fatal("docker traits")
	}
	if s.Identity() != "" {
		t.Fatal("a unit has no identity")
	}
}

// The roots place a service directory: the root's own path (not
// <root>/<name>), its group levels; the default home comes from them.
func TestRootsPlace(t *testing.T) {
	rs := Roots{{Name: "services", Path: "/r/services", Pattern: "{service}", Managed: true, MonitorDefault: true},
		{Name: "apps", Path: "/r/teams/apps", Pattern: "{group}/{service}", Managed: true, Default: true},
		{Name: "seen", Path: "/srv", Pattern: "{service}"}}
	if rs.DefaultHome() != "apps" {
		t.Fatal(rs.DefaultHome())
	}
	d, err := rs.Dir(Spec{Name: "web", Home: "apps", Group: "blue"})
	if err != nil || d != "/r/teams/apps/blue/web" {
		t.Fatal(d, err)
	}
	if _, err := rs.Dir(Spec{Name: "web", Home: "apps"}); err == nil {
		t.Fatal("a group level is missing")
	}
	if _, err := rs.Dir(Spec{Name: "web", Home: "seen"}); err == nil {
		t.Fatal("a watch root holds no service")
	}
	if on, err := rs.MonitorDefault("services", ""); err != nil || !on {
		t.Fatal(on, err)
	}
	if d, err := rs.Dir(Spec{Name: "web"}); err != nil || d != "" {
		t.Fatal(d, err)
	}
	s := Spec{Name: "web", Runtime: RuntimeSpec{Kind: RuntimeSystemd, Systemd: &SystemdSpec{Exec: Exec{Argv: []string{"bin/web"}}}}}
	s.Normalize(OriginManaged, Defaults{Ops: ops, Home: rs.DefaultHome()})
	if s.Home != "apps" {
		t.Fatal(s.Home)
	}
}
