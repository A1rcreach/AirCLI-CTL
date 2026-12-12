package authkeys

import "testing"

const (
	key1 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFIJsyUu5Olo3KGF95mqVM4l+dKlBAqlVw3SS8nTGdKL abuse-k1"
	fp1  = "SHA256:2/w/QUPkW6dh4qT9FWUv2Ld3iKh6kRaRRAWiWqI5O0k"
	key2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJRl1pd9K5OCPVVfwQ/c0AVhXalySvonrL7zgxq1soPR abuse-k2"
	fp2  = "SHA256:W24JoLpU818WYA27M3KGc/XD9jE77O7ukKLbhqlaidw"
)

func TestFingerprintMatchesOpenSSH(t *testing.T) {
	k, err := Parse(key1)
	if err != nil || k.Fingerprint != fp1 || k.Comment != "abuse-k1" {
		t.Fatalf("got %+v %v", k, err)
	}
}

func TestParseSingleRejectsSmuggling(t *testing.T) {
	for _, bad := range []string{
		key1 + "\n" + key2,
		`command="/bin/true" ` + key1,
		"ssh-ed25519 notbase64!!",
		"ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAIFIJsyUu5Olo3KGF95mqVM4l+dKlBAqlVw3SS8nTGdKL", // type mismatch
	} {
		if _, err := ParseSingle(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestFileEditsAndDelta(t *testing.T) {
	k1, _ := Parse(key1)
	k2, _ := Parse(key2)
	before := ParseFile("# user comment\n" + key1 + "\n")
	after := ParseFile(before.Render())
	if err := after.Add(k2); err != nil {
		t.Fatal(err)
	}
	if err := CheckDelta(before, after, []string{fp2}, nil); err != nil {
		t.Fatal(err)
	}
	if err := CheckDelta(before, after, nil, nil); err == nil {
		t.Fatal("undeclared key accepted (C5)")
	}
	if err := after.Disable(fp1); err != nil {
		t.Fatal(err)
	}
	if got := after.Active(); len(got) != 1 || got[0] != fp2 {
		t.Fatalf("active %v", got)
	}
	re := ParseFile(after.Render())
	if err := re.Enable(fp1); err != nil {
		t.Fatal(err)
	}
	if err := re.Remove(k1.Fingerprint); err != nil {
		t.Fatal(err)
	}
	if re.Render() != "# user comment\n"+key2+"\n" {
		t.Fatalf("render %q", re.Render())
	}
	if ParseFile("").Render() != "" {
		t.Fatal("empty file not preserved")
	}
}
