package e2e_test

import (
	"encoding/json"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

func hostStep(intent api.Intent, target string, payload any) api.Step {
	s := api.Step{Intent: intent, Target: target}
	if payload != nil {
		s.Payload, _ = json.Marshal(payload)
	}
	return s
}

// The host.* floor refuses whatever the control service sends: reserved
// accounts, privileged groups other than sudo, the ops identity, unknown
// kinds, a login shell for a service account, and an irreversible step
// sharing its plan.
func TestHostPlanFloor(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	for i, c := range []struct {
		steps []api.Step
		code  api.Code
	}{
		{[]api.Step{hostStep(api.IntentHostUserEnsure, "root", api.HostUser{Kind: "human"})}, api.CodeSafetyCheck},
		{[]api.Step{hostStep(api.IntentHostUserEnsure, "carol", api.HostUser{Kind: "admin"})}, api.CodeInvalid},
		{[]api.Step{hostStep(api.IntentHostUserEnsure, "carol", api.HostUser{Kind: "system", Shell: "/bin/bash"})}, api.CodeInvalid},
		{[]api.Step{hostStep(api.IntentHostUserRemove, "ops", nil)}, api.CodeSafetyCheck},
		{[]api.Step{hostStep(api.IntentHostGroupEnsure, "docker", nil)}, api.CodeSafetyCheck},
		{[]api.Step{hostStep(api.IntentHostGroupMember, "docker", api.HostMember{User: "alice", Present: true})}, api.CodeSafetyCheck},
		{[]api.Step{hostStep(api.IntentHostSudoersPut, "root", api.HostSudoers{Present: true})}, api.CodeSafetyCheck},
		{[]api.Step{hostStep(api.IntentHostGroupEnsure, "crew", nil), hostStep(api.IntentHostGroupRemove, "crew", nil)}, api.CodeSafetyCheck},
	} {
		if got := world.Code(w.Daemon(api.OpPlanApply, unitPlan("ctl:host-floor", c.steps...), nil)); got != c.code {
			t.Errorf("case %d: %s, want %s", i, got, c.code)
		}
	}
}

// Sudo goes only to login users: a service account is refused when the
// step runs, and the whole plan rolls back.
func TestHostSudoOnlyForLoginUsers(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Must("alice", api.OpHostUserCreate, api.UserCreateParams{Name: "svc1", Kind: "system"}, nil)
	p := unitPlan("ctl:host-sudo1", hostStep(api.IntentHostSudoersPut, "svc1", api.HostSudoers{Present: true}),
		hostStep(api.IntentHostGroupMember, "sudo", api.HostMember{User: "svc1", Present: true}))
	if err := w.Daemon(api.OpPlanApply, p, nil); err == nil {
		t.Fatal("sudo for a service account was applied")
	}
	if err := w.As("alice", api.OpHostUserSudoGrant, api.NameParams{Name: "svc1"}, nil); world.Code(err) != api.CodeInvalid {
		t.Fatalf("CTL granted sudo to a service account: %v", err)
	}
}

// Deleting a user commits the record deletion only with the plan, and
// unbinds the sign-in accounts bound to it.
func TestUserDeleteThroughPlan(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Must("alice", api.OpHostUserCreate, api.UserCreateParams{Name: "carol", Kind: "human"}, nil)
	var u api.UserInfo
	w.Must("alice", api.OpHostUserShow, api.NameParams{Name: "carol"}, &u)
	if !u.Manageable || u.Kind != "human" {
		t.Fatalf("created %+v", u)
	}
	w.Must("alice", api.OpHostUserDelete, api.NameParams{Name: "carol"}, nil)
	if err := w.As("alice", api.OpHostUserShow, api.NameParams{Name: "carol"}, nil); world.Code(err) != api.CodeNotFound {
		t.Fatalf("deleted user still shown: %v", err)
	}
	if err := w.As("alice", api.OpHostUserDelete, api.NameParams{Name: "carol"}, nil); world.Code(err) != api.CodeNotFound {
		t.Fatalf("second delete: %v", err)
	}
}
