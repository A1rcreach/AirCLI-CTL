package spitest

import (
	"context"
	"errors"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// Backend checks the promises every runtime backend keeps for each of
// refs: Describe names every action and read with a reason for each
// refusal (and each extension, which only a backend implementing
// spi.Extension describes); a read it calls possible has its interface (stats: spi.Stats)
// and one it refuses answers fault.Unsupported there (or fault.NotFound
// for an object that is not there); Observe of an object that is not
// there is no error, only Present false.
func Backend(t *testing.T, b spi.Backend, refs []spi.Ref) {
	t.Helper()
	ctx := context.Background()
	if st := b.Probe(ctx); st.Kind != b.Kind() {
		t.Errorf("probe kind %s of backend %s", st.Kind, b.Kind())
	}
	for _, r := range refs {
		o, err := b.Observe(ctx, r)
		if err != nil {
			t.Errorf("observe %+v: %v", r, err)
			continue
		}
		c := b.Describe(ctx, r, o)
		for _, a := range spi.Actions {
			s, ok := c.Ops[a]
			if !ok {
				t.Errorf("%+v: describe names no %s", r, a)
			}
			if !s.OK && s.Reason.Key == "" {
				t.Errorf("%+v: %s refused without a reason", r, a)
			}
		}
		if len(c.Ops) != len(spi.Actions) {
			t.Errorf("%+v: describe names actions beyond spi.Actions: %v", r, c.Ops)
		}
		for _, k := range []string{spi.ReadLogs, spi.ReadLogsFollow, spi.ReadStats} {
			s, ok := c.Read[k]
			if !ok || (!s.OK && s.Reason.Key == "") {
				t.Errorf("%+v: read %s: %+v (named %v)", r, k, s, ok)
			}
		}
		_, isExt := b.(spi.Extension)
		if len(c.Ext) > 0 && !isExt {
			t.Errorf("%+v: extensions described without spi.Extension", r)
		}
		for name, s := range c.Ext {
			if !s.OK && s.Reason.Key == "" {
				t.Errorf("%+v: extension %s refused without a reason", r, name)
			}
		}
		st, isStats := b.(spi.Stats)
		switch {
		case c.Read[spi.ReadStats].OK && !isStats:
			t.Errorf("%+v: stats described possible without spi.Stats", r)
		case !c.Read[spi.ReadStats].OK && isStats:
			if _, err := st.Stats(ctx, r); !errors.Is(err, fault.Unsupported) && !(!o.Present && errors.Is(err, fault.NotFound)) {
				t.Errorf("%+v: stats refused by describe, Stats answers %v", r, err)
			}
		}
	}
}
