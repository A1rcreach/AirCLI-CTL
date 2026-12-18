package fakekube

import (
	"encoding/json"
	"path/filepath"
	"testing"
)

// A state read back from its JSON file (as airctl-fakekube does) holds
// null for a workload without a template: it gets the default one.
func TestStateFileRoundTrip(t *testing.T) {
	b, _ := json.Marshal(State{Workloads: []Workload{{Kind: "deployment", Namespace: "default", Name: "api", Replicas: 1, Image: "api:1"}}})
	var st State
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatal(err)
	}
	s, err := Serve(filepath.Join(t.TempDir(), "kubeconfig"), st)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if w := s.State().Workloads[0]; len(containers(s.template(&w))) != 1 {
		t.Fatalf("template: %s", w.Template)
	}
}
