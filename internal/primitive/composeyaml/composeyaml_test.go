package composeyaml

import (
	"errors"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

func TestComposeValidateSecurityFloor(t *testing.T) {
	valid := "services:\n  web:\n    image: nginx:1.27\n    volumes:\n      - /srv/web/data:/usr/share/nginx/html:ro\n"
	if err := Validate(valid); err != nil {
		t.Fatalf("valid compose rejected: %v", err)
	}

	cases := []struct {
		name string
		yaml string
	}{
		{"privileged", "services:\n  x:\n    image: alpine\n    privileged: true\n"},
		{"host_net", "services:\n  x:\n    image: alpine\n    network_mode: host\n"},
		{"cap_sys_admin", "services:\n  x:\n    image: alpine\n    cap_add: [SYS_ADMIN]\n"},
		{"docker_sock", "services:\n  x:\n    image: alpine\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n"},
		{"etc_mount", "services:\n  x:\n    image: alpine\n    volumes:\n      - /etc/shadow:/mnt/shadow\n"},
		{"airctl_mount", "services:\n  x:\n    image: alpine\n    volumes:\n      - /srv/ac/.airctl/secrets:/mnt/s\n"},
	}
	for _, tc := range cases {
		err := Validate(tc.yaml)
		if !errors.Is(err, fault.SafetyCheck) {
			t.Errorf("%s: got %v, want SafetyCheck", tc.name, err)
		}
	}
}
