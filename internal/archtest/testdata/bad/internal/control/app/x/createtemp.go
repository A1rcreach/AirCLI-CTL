package x

import stdos "os"

func tmpFile() {
	_, _ = stdos.CreateTemp("", "a-*")
	_, _ = stdos.MkdirTemp((""), "b-*")
	_, _ = stdos.CreateTemp(stdos.TempDir(), "c-*")
	_, _ = stdos.MkdirTemp("/var/lib/airctl/tmp", "d-*")
}
