package accounts

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestParse(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "passwd"), []byte("root:x:0:0:root:/root:/bin/bash\n# c\nops:x:1000:1000::/home/ops:/usr/sbin/nologin\nbad:line\nbob:x:1001:1001:Bob:/home/bob:/bin/bash\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "group"), []byte("root:x:0:\nsudo:x:27:bob\nops:x:1000:\nbob:x:1001:\nteam:x:2000:ops,bob\n"), 0o644)
	s := &System{Etc: dir}
	u, err := s.User("bob")
	if err != nil || u.UID != 1001 || u.Home != "/home/bob" || u.Shell != "/bin/bash" {
		t.Fatalf("%+v %v", u, err)
	}
	if _, err := s.User("bad"); err == nil {
		t.Fatal("malformed line parsed")
	}
	if u, err := s.UserByUID(1000); err != nil || u.Name != "ops" {
		t.Fatalf("%+v %v", u, err)
	}
	gs, err := s.GroupsOf("bob")
	if err != nil || !reflect.DeepEqual(gs, []string{"bob", "sudo", "team"}) {
		t.Fatalf("%v %v", gs, err)
	}
	if got := s.SudoersPath("bob"); got != filepath.Join(dir, "sudoers.d", "airctl-bob") {
		t.Fatal(got)
	}
}
