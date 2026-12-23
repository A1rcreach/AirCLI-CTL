//go:build harness

package acceptance

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/execx"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/wait"
)

// S-*: secrets against real systemd-creds and LoadCredentialEncrypted=.

// credHelper is the service body for S-1: it records the sha256 of the
// credential it got as a file and as $AGENT_TOKEN (never the value).
func credHelper(out string) int {
	file, err := os.ReadFile(filepath.Join(os.Getenv("CREDENTIALS_DIRECTORY"), "token"))
	if err != nil {
		fmt.Println(err)
		return 1
	}
	sum := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:8]) }
	line := fmt.Sprintf("file=%s env=%s\n", sum(bytes.TrimSuffix(file, []byte("\n"))), sum([]byte(os.Getenv("AGENT_TOKEN"))))
	if err := os.WriteFile(out, []byte(line), 0o644); err != nil {
		fmt.Println(err)
		return 1
	}
	select {}
}

// waitOr is waitFor with a diagnosis on timeout.
func waitOr(t *testing.T, what string, cond func() bool, diag func() string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(wait.DefaultPoll)
	}
	t.Fatalf("timed out waiting for %s\n%s", what, diag())
}

// unitDiag describes a unit for a failure message (its journal only
// holds what the helper and the launcher print: never a value).
func unitDiag(t *testing.T, unit string) string {
	a, f := unitState(t, unit)
	out, _ := sh("journalctl", "-u", unit, "-o", "cat", "--no-pager", "-n", "30")
	body, _ := os.ReadFile("/etc/systemd/system/" + unit + ".d/50-airctl.conf")
	return fmt.Sprintf("state %s/%s\njournal:\n%s\nunit:\n%s", a, f, out, body)
}

func shortSum(v string) string { s := sha256.Sum256([]byte(v)); return hex.EncodeToString(s[:8]) }

func randomSecret(t *testing.T) string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// scanFor reports where value (or its base64/hex) occurs.
func scanFor(t *testing.T, value string, outputs []string) []string {
	return scanBytes(t, []byte(value), outputs)
}

// scanBytes is scanFor for a binary value; it also looks into the
// temporary directories.
func scanBytes(t *testing.T, value []byte, outputs []string) []string {
	forms := [][]byte{value, []byte(base64.StdEncoding.EncodeToString(value)), []byte(hex.EncodeToString(value))}
	has := func(b []byte) bool {
		for _, f := range forms {
			if bytes.Contains(b, f) {
				return true
			}
		}
		return false
	}
	var found []string
	for _, dir := range []string{root + "/.airctl/data", root + "/.airctl/secrets", root + "/.airctl/backups", root + "/.airctl/tmp", "/var/lib/airctl", "/etc/systemd/system", "/tmp", "/var/tmp", "/run/airctl", "/run/airctl-ctl"} {
		_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || strings.HasSuffix(p, ".cred") {
				return nil
			}
			if b, err := os.ReadFile(p); err == nil && has(b) {
				found = append(found, p)
			}
			return nil
		})
	}
	if out, err := sh("journalctl", "-o", "cat", "--no-pager"); err == nil && has([]byte(out)) {
		found = append(found, "journal")
	}
	for i, o := range outputs {
		if has([]byte(o)) {
			found = append(found, fmt.Sprintf("cli output %d", i))
		}
	}
	return found
}

func TestS_1_SecretDeliveredRotatedNeverLeaked(t *testing.T) {
	first, second := randomSecret(t), randomSecret(t)
	var outs []string
	run := func(stdin string, args ...string) {
		t.Helper()
		r := asIn("adm1", stdin, args...)
		if r.Code != 0 {
			t.Fatalf("%v: %s", args, r)
		}
		outs = append(outs, r.Out, r.Err)
	}
	run(first+"\n", "secret", "set", "sec/token", "--from-stdin", "--note", "acceptance", "--yes")
	cred := root + "/.airctl/secrets/services/sec/token/1.cred"
	if m, o := stat(t, cred); m != 0o600 || o != "root:root" {
		t.Fatalf("version file %o %s", m, o)
	}
	if m, _ := stat(t, root+"/.airctl/secrets/services/sec"); m != 0o700 {
		t.Fatalf("secret dir %o", m)
	}
	if out, err := sh("systemd-creds", "decrypt", "--name=", cred, "-"); err != nil || out != first {
		t.Fatalf("decrypt: %v", err)
	}
	result := root + "/services/sec1/data/result"
	run("", "service", "create", "sec1", "--exec", helper, "--exec", "accept-cred", "--exec", result,
		"--rw-path", "data", "--credential", "token=secret://sec/token,deliver=env:AGENT_TOKEN", "--yes")
	t.Cleanup(func() {
		_ = as("adm1", "service", "uninstall", "sec1", "--yes")
		_ = as("adm1", "service", "delete", "sec1", "--yes")
		_ = as("adm1", "secret", "delete", "sec/token", "--yes")
	})
	run("", "service", "install", "sec1", "--yes")
	want := func(v string) func() bool {
		return func() bool {
			b, _ := os.ReadFile(result)
			return string(b) == fmt.Sprintf("file=%s env=%s\n", shortSum(v), shortSum(v))
		}
	}
	waitOr(t, "service sees the first value", want(first), func() string { return unitDiag(t, "sec1.service") })
	if r := as("bob", "secret", "list"); r.Code == 0 {
		t.Fatal("non-admin listed secrets")
	}
	if out, err := sh("runuser", "-u", "bob", "--", "cat", "/run/credentials/sec1.service/token"); err == nil {
		t.Fatalf("another user read the credential: %d bytes", len(out))
	}
	if d := driftOf(planOf(t, "adm1", "sec1"), "sec1"); len(d) != 0 {
		t.Fatalf("credential launcher seen as drift: %+v", d)
	}
	_ = os.Remove(result)
	run(second+"\n", "secret", "rotate", "sec/token", "--from-stdin", "--yes")
	waitOr(t, "service sees the rotated value", want(second), func() string { return unitDiag(t, "sec1.service") })
	info := decode[api.SecretInfo](t, ok(t, "adm1", "secret", "show", "sec/token"))
	if info.Current != 2 || len(info.Versions) != 2 || info.Versions[0].State != "retiring" {
		t.Fatalf("after rotate %+v", info)
	}
	run("", "secret", "prune", "sec/token", "--yes")
	if exists(cred) {
		t.Fatal("pruned version kept")
	}
	deny(t, api.CodeConflict, "adm1", "secret", "delete", "sec/token", "--yes")
	for _, args := range [][]string{{"secret", "list"}, {"secret", "show", "sec/token"}, {"service", "show", "sec1"},
		{"service", "unit", "sec1"}, {"audit", "exec", "list", "-n", "500"}, {"events", "-n", "1000"}} {
		run("", args...)
	}
	run("", "service", "uninstall", "sec1", "--yes")
	run("", "service", "delete", "sec1", "--yes")
	run("", "secret", "delete", "sec/token", "--yes")
	if exists(root + "/.airctl/secrets/services/sec") {
		t.Fatal("secret directory left behind")
	}
	time.Sleep(time.Second) // real journald flush window before scanning logs for secret material
	for _, v := range []string{first, second} {
		if l := scanFor(t, v, outs); len(l) > 0 {
			t.Fatalf("secret value found in %v", l)
		}
	}
}

// TestS_CredSealLeavesNoPlaintext: a cred.seal generate plan leaves its
// value only inside the ciphertext: after the seal (decrypted here as
// root, never printed) the value is in none of airctl.db (journal,
// audit), ctl.db, the journal's backups, the temporary directories,
// journald or the reply.
func TestS_CredSealLeavesNoPlaintext(t *testing.T) {
	name := fmt.Sprintf("probe-%d", time.Now().UnixNano())
	b, _ := json.Marshal(api.CredSeal{Generate: &api.CredGenerate{Bytes: 32}})
	frame := rawPlan("scan", "credscan", api.Step{Intent: api.IntentCredSeal, Target: "scan/" + name, Payload: b})
	out, err := sh("env", "AIRCTL_ACCEPT_RAW="+frame, helper)
	if err != nil || !strings.Contains(out, `"ok":true`) {
		t.Fatalf("cred.seal: %v %s", err, out)
	}
	file := root + "/.airctl/secrets/creds/scan/" + name + ".cred"
	r, err := execx.Run(context.Background(), []string{"/usr/bin/systemd-creds", "decrypt", "--name=", file, "-"}, execx.Options{})
	value := r.Stdout
	defer clear(value)
	if err != nil || len(value) != 32 {
		t.Fatalf("the sealed credential does not decrypt to 32 bytes (%d): %v", len(value), err)
	}
	if found := scanBytes(t, value, []string{out}); len(found) > 0 {
		t.Fatalf("the generated value was found in %v", found)
	}
}
