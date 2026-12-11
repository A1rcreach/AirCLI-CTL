package install

import "testing"

func TestConfigValidate(t *testing.T) {
	c := DefaultConfig()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.Root = "relative"
	if err := c.Validate(); err == nil {
		t.Fatal("relative root accepted")
	}
}

func TestRenderServiceRejectsUnsafePaths(t *testing.T) {
	if _, err := RenderService("/usr/local/lib/airctl/airctl-1 ; rm", ConfigPath); err == nil {
		t.Fatal("unsafe binary path accepted")
	}
	s, err := RenderService("/usr/local/lib/airctl/airctl-1.0.0", ConfigPath)
	if err != nil || s == "" {
		t.Fatal(err)
	}
}
