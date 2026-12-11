package main

import "testing"

func TestConfigStrict(t *testing.T) {
	c := DefaultConfig()
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	c.Root = "relative"
	if err := c.validate(); err == nil {
		t.Fatal("relative root accepted")
	}
}
