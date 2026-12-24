package e2e_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dpol "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakedocker"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakekube"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
)

// TestSystemStatusFiltersUnauthorizedPorts verifies that system.status does not
// leak listening ports of services the caller is not authorized to see.
func TestSystemStatusFiltersUnauthorizedPorts(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	if err := create(w, "alice", "public-svc", func(s *api.ServiceSpec) { s.ListenPorts = []int{8080} }); err != nil {
		t.Fatal(err)
	}
	if err := create(w, "alice", "secret-svc", func(s *api.ServiceSpec) { s.ListenPorts = []int{9090} }); err != nil {
		t.Fatal(err)
	}
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "public-svc"}, nil)
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "secret-svc"}, nil)
	// Declared ports stay 8080/9090; actual listeners use different ports
	// attributed by unit, plus an unowned socket that must not leak.
	w.Procs.Listen = []spi.Listener{
		{Port: 8081, Unit: "public-svc.service"},
		{Port: 9091, Unit: "secret-svc.service"},
		{Port: 22},
	}

	w.Account("narrow", "", "")
	w.Must("alice", api.OpAccessGrantCreate, api.AccessGrantCreateParams{
		Account: "narrow",
		Source:  port.GrantDirect,
		Rules: []api.RoleRule{
			{Effect: string(dpol.EffectAllow), Ops: []string{string(api.OpSystemStatus)}, Fields: api.AllFields()},
			{Effect: string(dpol.EffectAllow), Ops: []string{string(api.OpServiceShow)}, When: []api.Cond{condEq("resource.name", "public-svc")}, Fields: api.AllFields()},
		},
	}, nil)
	w.Must("root", api.OpIdentityPasswd, api.PasswdParams{Account: "narrow", Password: "a-very-long-password-2"}, nil)
	_, narrowWeb := login(t, w, "narrow", "a-very-long-password-2")

	var st api.StatusResult
	if err := webCall(w, narrowWeb, api.OpSystemStatus, api.Empty{}, &st); err != nil {
		t.Fatalf("system.status: %v", err)
	}
	if len(st.Services) != 1 || st.Services[0].Name != "public-svc" {
		t.Fatalf("expected only public-svc, got %+v", st.Services)
	}
	if slices.Contains(st.Ports, 9091) {
		t.Fatalf("unauthorized service actual port 9091 leaked in system.status: %v", st.Ports)
	}
	if slices.Contains(st.Ports, 22) {
		t.Fatalf("unattributed listener 22 leaked in system.status: %v", st.Ports)
	}
	if !slices.Contains(st.Ports, 8081) {
		t.Fatalf("authorized service actual port 8081 missing from system.status: %v", st.Ports)
	}
	if slices.Contains(st.Ports, 8080) || slices.Contains(st.Ports, 9090) {
		t.Fatalf("declared ports must not stand in for actual listeners: %v", st.Ports)
	}
}

// TestSystemStatusDockerPortAttributionAndDedupe verifies end-to-end through
// spi.PortReporter that:
//  1. A Docker container with empty declared listen_ports still keeps its
//     actual published HostPort in partial system.status;
//  2. A public container declaring a colliding port does NOT leak an
//     unauthorized container's actual listening port;
//  3. Duplicate host listener rows (e.g. dual-stack sockets) are deduplicated
//     in system.status.listening_ports.
func TestSystemStatusDockerPortAttributionAndDedupe(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	pubID := fakedocker.ID("pub-ctr")
	secID := fakedocker.ID("sec-ctr")
	st := fakedocker.State{
		Containers: []fakedocker.Container{
			{
				ID: pubID, Name: "pub-ctr", Image: "nginx:1", Status: "running",
				Ports: []fakedocker.Port{{ContainerPort: 80, Proto: "tcp", HostIP: "0.0.0.0", HostPort: 8088}},
			},
			{
				ID: secID, Name: "sec-ctr", Image: "redis:7", Status: "running",
				Ports: []fakedocker.Port{{ContainerPort: 6379, Proto: "tcp", HostIP: "0.0.0.0", HostPort: 6388}},
			},
		},
	}
	w.StartDocker(st, fakedocker.Options{})
	// Empty listen_ports on pub-ctr; register both containers.
	w.Must("alice", api.OpServiceRegister, api.ServiceRegisterParams{
		Name: "pub-ctr",
		Ref:  api.RuntimeRef{Kind: "docker", Docker: &api.DockerRef{Name: "pub-ctr"}},
	}, nil)
	w.Must("alice", api.OpServiceRegister, api.ServiceRegisterParams{
		Name: "sec-ctr",
		Ref:  api.RuntimeRef{Kind: "docker", Docker: &api.DockerRef{Name: "sec-ctr"}},
	}, nil)
	// Simulate dual-stack duplicate listeners for 8088 and another container on 6388.
	w.Procs.Listen = []spi.Listener{
		{Port: 8088, PID: 1001, Unit: "docker-" + pubID + ".scope"},
		{Port: 8088, PID: 1002, Unit: "docker-" + pubID + ".scope"},
		{Port: 6388, PID: 2001, Unit: "docker-" + secID + ".scope"},
		{Port: 22, PID: 1, Unit: "init.scope"},
	}

	w.Account("viewer", "", "")
	w.Must("alice", api.OpAccessGrantCreate, api.AccessGrantCreateParams{
		Account: "viewer",
		Source:  port.GrantDirect,
		Rules: []api.RoleRule{
			{Effect: string(dpol.EffectAllow), Ops: []string{string(api.OpSystemStatus)}, Fields: api.AllFields()},
			{Effect: string(dpol.EffectAllow), Ops: []string{string(api.OpServiceShow)}, When: []api.Cond{condEq("resource.name", "pub-ctr")}, Fields: api.AllFields()},
		},
	}, nil)
	w.Must("root", api.OpIdentityPasswd, api.PasswdParams{Account: "viewer", Password: "a-very-long-password-5"}, nil)
	_, viewerWeb := login(t, w, "viewer", "a-very-long-password-5")

	var partial api.StatusResult
	if err := webCall(w, viewerWeb, api.OpSystemStatus, api.Empty{}, &partial); err != nil {
		t.Fatalf("partial system.status: %v", err)
	}
	if len(partial.Services) != 1 || partial.Services[0].Name != "pub-ctr" {
		t.Fatalf("expected only pub-ctr, got %+v", partial.Services)
	}
	if !slices.Equal(partial.Services[0].ListeningPorts, []int{8088}) {
		t.Fatalf("expected pub-ctr listening_ports [8088], got %v", partial.Services[0].ListeningPorts)
	}
	if !slices.Equal(partial.Ports, []int{8088}) {
		t.Fatalf("expected deduplicated partial ports [8088], got %v", partial.Ports)
	}

	// Admin view must deduplicate 8088 and strictly exclude unowned init.scope:22 (2A).
	var full api.StatusResult
	w.Must("alice", api.OpSystemStatus, api.Empty{}, &full)
	if !slices.Equal(full.Ports, []int{6388, 8088}) {
		t.Fatalf("expected deduplicated service-scoped full ports [6388 8088], got %v", full.Ports)
	}
}

// TestSystemStatusFailsWhenListenersFail verifies that a /proc listener read
// failure propagates loudly instead of returning an empty listening_ports list.
func TestSystemStatusFailsWhenListenersFail(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Procs.ListenErr = errors.New("proc net tcp unavailable")
	var st api.StatusResult
	if err := w.As("root", api.OpSystemStatus, api.Empty{}, &st); err == nil {
		t.Fatalf("expected system.status to fail on Listeners error, got %+v", st)
	}
}

// TestSystemStatusZeroAndAllVisibleNeverLeakUnownedPorts verifies 2A:
// neither a zero-service host nor a narrow caller who sees all registered
// services may ever receive unattributed host ports such as sshd:22.
func TestSystemStatusZeroAndAllVisibleNeverLeakUnownedPorts(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Procs.Listen = []spi.Listener{
		{Port: 22, PID: 1, Unit: "init.scope"},
		{Port: 7001, PID: 500, Unit: "only-svc.service"},
	}
	w.Account("viewer", "", "")
	w.Must("alice", api.OpAccessGrantCreate, api.AccessGrantCreateParams{
		Account: "viewer",
		Source:  port.GrantDirect,
		Rules: []api.RoleRule{
			{Effect: string(dpol.EffectAllow), Ops: []string{string(api.OpSystemStatus)}, Fields: api.AllFields()},
			{Effect: string(dpol.EffectAllow), Ops: []string{string(api.OpServiceShow)}, Fields: api.AllFields()},
		},
	}, nil)
	w.Must("root", api.OpIdentityPasswd, api.PasswdParams{Account: "viewer", Password: "a-very-long-password-8"}, nil)
	_, viewer := login(t, w, "viewer", "a-very-long-password-8")

	// Zero registered services (len(kept)==0==len(r.Services)): must NOT leak port 22.
	var emptyStatus api.StatusResult
	if err := webCall(w, viewer, api.OpSystemStatus, api.Empty{}, &emptyStatus); err != nil {
		t.Fatalf("system.status (0 services): %v", err)
	}
	if len(emptyStatus.Ports) != 0 {
		t.Fatalf("0-service host leaked unowned ports: %v", emptyStatus.Ports)
	}

	// Single registered service, all visible (len(kept)==1==len(r.Services)): only 7001, never 22.
	if err := create(w, "alice", "only-svc", nil); err != nil {
		t.Fatal(err)
	}
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "only-svc"}, nil)
	var oneStatus api.StatusResult
	if err := webCall(w, viewer, api.OpSystemStatus, api.Empty{}, &oneStatus); err != nil {
		t.Fatalf("system.status (1 service): %v", err)
	}
	if !slices.Equal(oneStatus.Ports, []int{7001}) {
		t.Fatalf("1-service all-visible host want ports [7001], got %v", oneStatus.Ports)
	}
}

// TestDockerPortCollisionFailClosed verifies that a Docker container declaring
// a published HostPort whose kernel listener is owned by a foreign service or
// unknown PID 0 never claims or leaks that port.
func TestDockerPortCollisionFailClosed(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	pubID := fakedocker.ID("pub-col")
	w.StartDocker(fakedocker.State{
		Containers: []fakedocker.Container{
			{
				ID: pubID, Name: "pub-col", Image: "nginx:1", Status: "running",
				Ports: []fakedocker.Port{
					{ContainerPort: 80, Proto: "tcp", HostIP: "0.0.0.0", HostPort: 7777},
					{ContainerPort: 81, Proto: "tcp", HostIP: "0.0.0.0", HostPort: 7778},
					{ContainerPort: 82, Proto: "tcp", HostIP: "0.0.0.0", HostPort: 7779},
				},
			},
		},
	}, fakedocker.Options{})
	w.Must("alice", api.OpServiceRegister, api.ServiceRegisterParams{
		Name: "pub-col",
		Ref:  api.RuntimeRef{Kind: "docker", Docker: &api.DockerRef{Name: "pub-col"}},
	}, nil)
	w.Procs.Listen = []spi.Listener{
		{Port: 7777, PID: 2001, Unit: "secret.service", Comm: "pasta"}, // foreign .service spoofing comm
		{Port: 7778, PID: 0},                         // unknown holder PID 0
		{Port: 7779, PID: 2003, Comm: "rootlesskit"}, // legitimate rootless Docker proxy
	}
	var st api.StatusResult
	w.Must("alice", api.OpSystemStatus, api.Empty{}, &st)
	if !slices.Equal(st.Ports, []int{7779}) {
		t.Fatalf("expected only verified proxy port [7779], got %v", st.Ports)
	}
}

// TestSystemStatusKubeHolderVerification verifies end-to-end in world that
// Kubernetes ObservedPorts attributes ONLY host sockets whose cgroup/unit
// matches a running pod of the workload, never claiming colliding foreign
// services even when declared as hostPort in the pod template.
func TestSystemStatusKubeHolderVerification(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	tmpl := `{"metadata":{"labels":{"app":"web"}},"spec":{"containers":[{"name":"app","image":"web:1","ports":[{"containerPort":80,"hostPort":9443,"protocol":"TCP"}]}]}}`
	w.StartKube(fakekube.State{
		Workloads: []fakekube.Workload{
			{Kind: "deployment", Namespace: "default", Name: "web", Replicas: 1, Template: []byte(tmpl)},
		},
	})
	w.Must("alice", api.OpServiceRegister, api.ServiceRegisterParams{
		Name: "pub-kube",
		Ref:  api.RuntimeRef{Kind: "kube", Kube: &api.KubeRef{Namespace: "default", Kind: "deployment", Name: "web"}},
	}, nil)
	if err := create(w, "alice", "secret-sd", nil); err != nil {
		t.Fatal(err)
	}
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "secret-sd"}, nil)

	cid := fakekube.PodContainerID("default", "web", 0, "app")
	w.Procs.Listen = []spi.Listener{
		{Port: 9444, PID: 3001, Unit: "cri-containerd-" + cid + ".scope"}, // owned by running pod
		{Port: 9443, PID: 3002, Unit: "secret-sd.service"},                // collides with declared hostPort!
		{Port: 22, PID: 0}, // unowned socket
	}

	w.Account("kube-viewer", "", "")
	w.Must("alice", api.OpAccessGrantCreate, api.AccessGrantCreateParams{
		Account: "kube-viewer",
		Source:  port.GrantDirect,
		Rules: []api.RoleRule{
			{Effect: string(dpol.EffectAllow), Ops: []string{string(api.OpSystemStatus)}, Fields: api.AllFields()},
			{Effect: string(dpol.EffectAllow), Ops: []string{string(api.OpServiceShow)}, When: []api.Cond{condEq("resource.name", "pub-kube")}, Fields: api.AllFields()},
		},
	}, nil)
	w.Must("root", api.OpIdentityPasswd, api.PasswdParams{Account: "kube-viewer", Password: "a-very-long-password-13"}, nil)
	_, caller := login(t, w, "kube-viewer", "a-very-long-password-13")

	var st api.StatusResult
	if err := webCall(w, caller, api.OpSystemStatus, api.Empty{}, &st); err != nil {
		t.Fatalf("system.status: %v", err)
	}
	if len(st.Services) != 1 || st.Services[0].Name != "pub-kube" {
		t.Fatalf("expected only pub-kube, got %+v", st.Services)
	}
	if !slices.Equal(st.Ports, []int{9444}) {
		t.Fatalf("expected only pod-holder-verified port [9444], got %v", st.Ports)
	}
}
