package dbusx

import "testing"

func TestObjectPathEscaping(t *testing.T) {
	if got := ObjectPath("airctl-demo.service"); got != "/org/freedesktop/systemd1/unit/airctl_2ddemo_2eservice" {
		t.Fatal(got)
	}
	if got := ObjectPath("1x.service"); got != "/org/freedesktop/systemd1/unit/_31x_2eservice" {
		t.Fatal(got)
	}
}
