package composeyaml

import "testing"

func TestValidateComposeYAML(t *testing.T) {
	okYAML := `
services:
  web:
    image: nginx:alpine
    environment:
      API_KEY: secret://my-api-key
    volumes:
      - /srv/web/data:/usr/share/nginx/html:ro
`
	if err := Validate(okYAML); err != nil {
		t.Fatalf("valid compose rejected: %v", err)
	}

	badCases := map[string]string{
		"privileged": `
services:
  web:
    image: alpine
    privileged: true
`,
		"host_network": `
services:
  web:
    image: alpine
    network_mode: host
`,
		"cap_sys_admin": `
services:
  web:
    image: alpine
    cap_add: [SYS_ADMIN]
`,
		"forbidden_bind": `
services:
  web:
    image: alpine
    volumes:
      - /etc/shadow:/shadow:ro
`,
		"devices": `
services:
  web:
    image: alpine
    devices:
      - /dev/sda:/dev/sda
`,
		"security_opt_unconfined": `
services:
  web:
    image: alpine
    security_opt:
      - seccomp:unconfined
`,
		"duplicate_keys": `
services:
  web:
    image: alpine
    image: ubuntu
`,
		"yaml_alias": `
x-base: &base
  image: alpine
services:
  web: *base
`,
	}
	for name, y := range badCases {
		if err := Validate(y); err == nil {
			t.Errorf("%s: expected rejection", name)
		}
	}
}
