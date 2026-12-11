package service

import (
	"reflect"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
)

// jsonShape describes a type by its JSON field names and kinds, so the
// wire contract and the domain contract can be compared.
func jsonShape(t reflect.Type, prefix string, out map[string]string) {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return
	}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "" || name == "-" {
			continue
		}
		ft := f.Type
		kind := ft.Kind().String()
		if ft.Kind() == reflect.Slice || ft.Kind() == reflect.Map || ft.Kind() == reflect.Pointer {
			kind += ":" + ft.Elem().Kind().String()
		}
		out[prefix+name] = kind
		jsonShape(ft, prefix+name+".", out)
	}
}

func TestWireContractMatchesDomain(t *testing.T) {
	a, d := map[string]string{}, map[string]string{}
	jsonShape(reflect.TypeOf(api.ServiceSpec{}), "", a)
	jsonShape(reflect.TypeOf(svc.Spec{}), "", d)
	if !reflect.DeepEqual(a, d) {
		t.Fatalf("api.ServiceSpec and service.Spec differ:\napi:    %v\ndomain: %v", a, d)
	}
}

func TestSpecRoundTrip(t *testing.T) {
	in := api.ServiceSpec{Name: "web", Kind: "server", Description: "d", Backend: "systemd",
		Run:         api.RunIdentity{User: "u", Group: "g"},
		Exec:        api.ServiceExec{Argv: []string{"run", "-v"}, WorkingDir: "w", Env: map[string]string{"A": "1"}, EnvPaths: map[string]string{"HOME": "h"}},
		Unit:        api.ServiceUnit{Name: "web.service", Restart: "always", RestartSec: 5, Hardening: "strict", ReadWritePaths: []string{"data"}},
		Credentials: []api.ServiceCredential{{Name: "t", Ref: "r", Deliver: "file"}},
		Monitor:     api.ServiceMonitor{Paths: []string{"/p"}, Ports: []int{80}, Containers: []string{"c"}, ExternalDeps: []string{"/d"}},
		Desired:     api.DesiredState{State: "running", Policy: "report"},
		DependsOn:   []string{"db"}}
	s, err := specFromAPI(in)
	if err != nil {
		t.Fatal(err)
	}
	if out := SpecToAPI(s); !reflect.DeepEqual(in, out) {
		t.Fatalf("round trip changed the contract:\n%+v\n%+v", in, out)
	}
}
