package e2e_test

import (
	"context"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

const (
	keyA = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl a@x"
	keyB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEzQ3ZqRa5F0xg0O2SrrUanU1RyPKlkiHdvYA4j5LBIr b@x"
)

func TestUserAndGroupAdministration(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	if err := w.As("bob", api.OpHostUserCreate, api.UserCreateParams{Name: "carol", Kind: "human"}, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("bob created a user: %v", err)
	}
	w.Must("alice", api.OpHostUserCreate, api.UserCreateParams{Name: "carol", Kind: "human"}, nil)
	w.Must("alice", api.OpHostUserCreate, api.UserCreateParams{Name: "robo", Kind: "bot"}, nil)
	gs, _ := w.Accounts.GroupsOf("robo")
	if !strings.Contains(strings.Join(gs, ","), "bots") {
		t.Fatalf("bot not in bots group: %v", gs)
	}
	w.Must("alice", api.OpHostUserDisable, api.NameParams{Name: "carol"}, nil)
	u, _ := w.Accounts.User("carol")
	if u.Shell == "/bin/bash" {
		t.Fatal("disable kept the login shell")
	}
	w.Must("alice", api.OpHostUserEnable, api.NameParams{Name: "carol"}, nil)

	// sudo grant writes a validated drop-in; revoke removes it
	w.Must("alice", api.OpHostUserSudoGrant, api.NameParams{Name: "carol"}, nil)
	if b, ok, _ := w.Accounts.ReadSudoers("carol"); !ok || !strings.Contains(string(b), "carol") {
		t.Fatalf("drop-in: %q %v", b, ok)
	}
	w.Must("alice", api.OpHostUserSudoRevoke, api.NameParams{Name: "carol"}, nil)
	if _, ok, _ := w.Accounts.ReadSudoers("carol"); ok {
		t.Fatal("drop-in survived revoke")
	}

	// privileged groups are never managed through group membership ops
	for _, g := range []string{"sudo", "docker", "root"} {
		err := w.As("alice", api.OpGroupMemberAdd, api.GroupMemberParams{Group: g, User: "carol"}, nil)
		if c := world.Code(err); c != api.CodeSafetyCheck && c != api.CodeDenied {
			t.Errorf("add to %s: %v", g, err)
		}
	}
	w.Must("alice", api.OpGroupCreate, api.NameParams{Name: "team"}, nil)
	w.Must("alice", api.OpGroupMemberAdd, api.GroupMemberParams{Group: "team", User: "carol"}, nil)
	var groups []api.GroupInfo
	w.Must("bob", api.OpGroupList, struct{}{}, &groups)
	found := false
	for _, g := range groups {
		if g.Name == "team" && g.Manageable && len(g.Members) == 1 {
			found = true
		}
	}
	if !found {
		t.Fatalf("%+v", groups)
	}
	w.Must("alice", api.OpGroupMemberRemove, api.GroupMemberParams{Group: "team", User: "carol"}, nil)
	w.Must("alice", api.OpGroupDelete, api.NameParams{Name: "team"}, nil)
	w.Must("alice", api.OpHostUserDelete, api.NameParams{Name: "carol"}, nil)
	if _, err := w.Accounts.User("carol"); err == nil {
		t.Fatal("user survived delete")
	}
	// reserved / existing system users are refused
	if err := w.As("alice", api.OpHostUserDelete, api.NameParams{Name: "root"}, nil); err == nil {
		t.Fatal("deleted root")
	}
}

func TestKeys(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	home := "/home/bob"
	w.Dropped.Keys[home] = "# hand written\n" + keyB + "\n"
	if err := w.As("bob", api.OpSSHKeyAdd, api.SSHKeyAddParams{User: "bob", PublicKey: keyA, Name: "laptop"}, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("member added a key: %v", err)
	}
	if err := w.As("alice", api.OpSSHKeyList, api.SSHKeyListParams{}, nil); world.Code(err) != api.CodeInvalid {
		t.Fatalf("unnamed sshkey.list: %v", err)
	}
	w.Must("alice", api.OpSSHKeyAdd, api.SSHKeyAddParams{User: "bob", PublicKey: keyA, Name: "laptop"}, nil)
	content := w.Dropped.Keys[home]
	if !strings.Contains(content, "# hand written") || !strings.Contains(content, keyB) || !strings.Contains(content, "AAAAIOMqq") {
		t.Fatalf("unmanaged content not preserved:\n%s", content)
	}
	for _, c := range w.Dropped.Calls {
		if strings.HasPrefix(c, "write 0 ") || strings.HasPrefix(c, "read 0 ") {
			t.Fatalf("home accessed as root: %s", c)
		}
	}
	var keys []api.SSHKeyInfo
	w.Must("alice", api.OpSSHKeyList, api.SSHKeyListParams{User: "bob"}, &keys)
	var fp string
	for _, k := range keys {
		if k.Managed {
			fp = k.Fingerprint
		}
	}
	if fp == "" {
		t.Fatalf("%+v", keys)
	}
	// SEC-C5: a concurrent edit by the user in between is not lost
	w.Dropped.Keys[home] += "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA3Rd2rWl1p5GjwBdZbGSn9Uv8lU+V3HUv8b1Xb8l6yI c@x\n"
	w.Must("alice", api.OpSSHKeyDisable, api.SSHKeyRefParams{User: "bob", Fingerprint: fp}, nil)
	if !strings.Contains(w.Dropped.Keys[home], "c@x") {
		t.Fatal("concurrent user edit lost")
	}
	if strings.Contains(w.Dropped.Keys[home], "laptop") && strings.Contains(w.Dropped.Keys[home], "\n"+keyA) {
		t.Fatal("disabled key still active")
	}
	w.Must("alice", api.OpSSHKeyEnable, api.SSHKeyRefParams{User: "bob", Fingerprint: fp}, nil)
	w.Must("alice", api.OpSSHKeyRevoke, api.SSHKeyRefParams{User: "bob", Fingerprint: fp}, nil)
	if strings.Contains(w.Dropped.Keys[home], "AAAAIOMqq") {
		t.Fatal("revoked key still present")
	}
	// invalid key material is rejected
	if err := w.As("alice", api.OpSSHKeyAdd, api.SSHKeyAddParams{User: "bob", PublicKey: "ssh-ed25519 AAAA\ncommand=\"x\" ssh-rsa AAA", Name: "x"}, nil); world.Code(err) != api.CodeInvalid {
		t.Fatalf("injected key accepted: %v", err)
	}
}

func TestSshdSetRollsBackOnBadConfig(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Must("alice", api.OpSshdSet, api.SshdSetParams{Key: "PasswordAuthentication", Value: "no"}, nil)
	before, _, err := w.Files.ReadFile(w.Sshd.Path, 1<<16)
	if err != nil {
		t.Fatal(err)
	}
	w.Sshd.Fail = true
	if err := w.As("alice", api.OpSshdSet, api.SshdSetParams{Key: "PermitRootLogin", Value: "no"}, nil); err == nil {
		t.Fatal("bad config accepted")
	}
	after, _, _ := w.Files.ReadFile(w.Sshd.Path, 1<<16)
	if string(before) != string(after) {
		t.Fatalf("drop-in not restored:\n%s\n---\n%s", before, after)
	}
	if err := w.As("alice", api.OpSshdSet, api.SshdSetParams{Key: "Match", Value: "all"}, nil); world.Code(err) != api.CodeInvalid {
		t.Fatalf("unknown key accepted: %v", err)
	}
	if err := w.As("bob", api.OpSshdSet, api.SshdSetParams{Key: "PasswordAuthentication", Value: "yes"}, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("bob changed sshd: %v", err)
	}
}

func TestAptInstallRunsTransientUnit(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	if err := w.As("bob", api.OpAptInstall, api.AptInstallParams{Package: "jq"}, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("bob ran apt: %v", err)
	}
	if err := w.As("alice", api.OpAptInstall, api.AptInstallParams{Package: "-oAPT::x=y"}, nil); world.Code(err) != api.CodeInvalid {
		t.Fatalf("option injection accepted: %v", err)
	}
	w.Must("alice", api.OpAptInstall, api.AptInstallParams{Package: "jq"}, nil)
	last := w.Units.Calls[len(w.Units.Calls)-1]
	if !strings.HasPrefix(last, "transient airctl-apt-") || !strings.HasSuffix(last, "install -y --no-install-recommends -- jq") {
		t.Fatalf("call %q", last)
	}
}

// Adoption never touches the vendor unit: install adds airctl's drop-in
// (list settings reset first), uninstall removes it and the unit is back to
// its vendor settings. No base unit is written over a unit that has a
// fragment.
func TestAdoptOverridesWithDropIn(t *testing.T) { // SEC-C2
	t.Parallel()
	w := world.New(t)
	orig := "[Service]\nExecStart=/usr/bin/legacy\n"
	_ = w.Files.WriteFile("/etc/systemd/system/legacy.service", []byte(orig), 0o644, 0, 0)
	_ = w.Files.EnsureDir("/aircreach/services/legacy", 0o2770, 0, 1000)
	if err := create(w, "alice", "legacy", nil); err != nil {
		t.Fatal(err)
	}
	adopt(t, w, "legacy.service", "legacy")
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "legacy"}, nil)
	if got, _ := w.UnitFiles.Fragment("legacy.service"); string(got) != orig {
		t.Fatalf("install changed the vendor unit: %q", got)
	}
	drop, mode, err := w.UnitFiles.Read("legacy.service")
	if err != nil || mode != 0o644 || !strings.Contains(string(drop), "ExecStart=\nExecStart=") {
		t.Fatalf("drop-in %o %v:\n%s", mode, err, drop)
	}
	no := false
	w.Must("alice", api.OpServiceUninstall, api.ServiceUninstallParams{Name: "legacy", Restart: &no}, nil)
	if _, _, err := w.UnitFiles.Read("legacy.service"); err == nil {
		t.Fatal("drop-in left after uninstall")
	}
	if got, _ := w.UnitFiles.Fragment("legacy.service"); string(got) != orig {
		t.Fatalf("vendor unit after uninstall: %q", got)
	}
}

// The operator's restart choice at the uninstall of an adopted unit
// (D-11): without one nothing happens (AIR-INVALID, the drop-in stays);
// --no-restart leaves the running process (same MainPID); --restart
// restarts it with the vendor settings (new MainPID).
func TestUninstallAdoptedRestartChoice(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	pid := func(unit string) uint32 {
		st, _ := w.Units.Status(context.Background(), unit)
		return st.MainPID
	}
	for _, n := range []string{"keep", "again"} {
		_ = w.Files.WriteFile("/etc/systemd/system/"+n+".service", []byte("[Service]\nExecStart=/usr/bin/"+n+"\n"), 0o644, 0, 0)
		_ = w.Files.EnsureDir("/aircreach/services/"+n, 0o2770, 0, 1000)
		if err := create(w, "alice", n, nil); err != nil {
			t.Fatal(err)
		}
		adopt(t, w, n+".service", n)
		w.Must("alice", api.OpServiceInstall, api.NameParams{Name: n}, nil)
		if _, err := w.Units.Start(context.Background(), n+".service"); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.As("alice", api.OpServiceUninstall, api.ServiceUninstallParams{Name: "keep"}, nil); world.Code(err) != api.CodeInvalid {
		t.Fatalf("uninstall of an adopted unit without a choice: %v", err)
	}
	if _, _, err := w.UnitFiles.Read("keep.service"); err != nil {
		t.Fatal("the refused uninstall removed the drop-in")
	}
	yes, no := true, false
	before := pid("keep.service")
	w.Must("alice", api.OpServiceUninstall, api.ServiceUninstallParams{Name: "keep", Restart: &no}, nil)
	if p := pid("keep.service"); p == 0 || p != before {
		t.Fatalf("no restart: main pid %d → %d", before, p)
	}
	before = pid("again.service")
	w.Must("alice", api.OpServiceUninstall, api.ServiceUninstallParams{Name: "again", Restart: &yes}, nil)
	if p := pid("again.service"); p == 0 || p == before {
		t.Fatalf("restart: main pid %d → %d", before, p)
	}
}

func TestHealthAndCrashRecovery(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Permit("bob", "service.*")
	if err := create(w, "bob", "web", nil); err != nil {
		t.Fatal(err)
	}
	var h api.HealthResult
	w.Must("bob", api.OpSystemHealth, struct{}{}, &h)
	if h.Unfinished != 0 || h.AuditChain != "ok" {
		t.Fatalf("%+v", h)
	}
	rep := w.Restart()
	if len(rep.Failed) != 0 {
		t.Fatalf("%+v", rep)
	}
}

func TestInstallNeverOverwritesForeignUnit(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Permit("bob", "service.*")
	_ = w.Files.WriteFile("/etc/systemd/system/foreign.service", []byte("[Service]\nExecStart=/x\n"), 0o644, 0, 0)
	if err := create(w, "bob", "foreign", nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("bob shadowed a foreign unit: %v", err)
	}
	if err := create(w, "alice", "foreign", nil); err != nil {
		t.Fatal(err)
	}
	if err := w.As("alice", api.OpServiceInstall, api.NameParams{Name: "foreign"}, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("install over unadopted unit: %v", err)
	}
}

// adopt binds unit to the created service name as alice: a dry run, then
// the adoption with its preview.
func adopt(t *testing.T, w *world.World, unit, name string) {
	t.Helper()
	p := api.ServiceAdoptParams{Source: "unit", Ref: sdRef(unit), Name: name, DryRun: true}
	var dry api.ServiceAdoptResult
	w.Must("alice", api.OpServiceAdopt, p, &dry)
	p.DryRun, p.Preview = false, dry.Preview
	w.Must("alice", api.OpServiceAdopt, p, nil)
}
