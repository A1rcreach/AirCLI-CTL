package credexec

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestBuild(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "token"), []byte("s3cr3t\n"), 0o600)
	p, err := parse([]string{"--env", "AGENT_TOKEN=token", "--arg", "2=token", "--", "/bin/agent", "-t", "PLACEHOLDER"})
	if err != nil {
		t.Fatal(err)
	}
	argv, env, err := build(p, []string{"CREDENTIALS_DIRECTORY=" + dir, "AGENT_TOKEN=old", "HOME=/x"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(argv, []string{"/bin/agent", "-t", "s3cr3t"}) {
		t.Fatalf("argv %q", argv)
	}
	if !slices.Contains(env, "AGENT_TOKEN=s3cr3t") || slices.Contains(env, "AGENT_TOKEN=old") || !slices.Contains(env, "HOME=/x") {
		t.Fatalf("env %q", env)
	}
	for _, bad := range [][]string{
		{"--", "agent"},
		{"--arg", "5=token", "--", "/bin/agent"},
		{"--env", "lower=token", "--", "/bin/agent"},
		{"--env", "K=../x", "--", "/bin/agent"},
		{"/bin/agent"},
	} {
		if _, err := parse(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	p, _ = parse([]string{"--env", "K=missing", "--", "/bin/agent"})
	if _, _, err := build(p, []string{"CREDENTIALS_DIRECTORY=" + dir}); err == nil {
		t.Fatal("missing credential accepted")
	}
	if _, _, err := build(p, nil); err == nil {
		t.Fatal("no credentials directory accepted")
	}
}
