package plan

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Proxy is the machine module for the gateway configuration
// (proxy.apply): the CTL service renders the site blocks; the daemon puts
// the fixed management endpoint in front (port.GatewayRuntime.Compose),
// has the gateway program validate the result, then installs it into the
// one configured file and loads it in place. The undo restores the
// previous file and loads it back. Runtime is nil when the gateway is not
// configured: the step is refused.
type Proxy struct {
	Runtime port.GatewayRuntime
	Files   port.Files
}

// ProxyTarget is the only target of a proxy.apply step: the file is the
// configured one, never named by the plan.
const ProxyTarget = "gateway"

const undoProxyReload = "plan.proxy.reload"

// Intents names the intents the module performs.
func (p *Proxy) Intents() []api.Intent { return []api.Intent{api.IntentProxyApply} }

// Check is the safety floor of a proxy step: the fixed target, no expect,
// a bounded configuration of site blocks only — no global options block
// and no admin directive (the daemon fixes the management endpoint).
func (p *Proxy) Check(s api.Step) error {
	if s.Target != ProxyTarget {
		return fmt.Errorf("proxy.apply: the target is %q", ProxyTarget)
	}
	if s.Expect != "" {
		return fmt.Errorf("proxy.apply carries no expect")
	}
	var c api.ProxyApply
	if err := decodeStrict(s.Payload, &c); err != nil {
		return fmt.Errorf("proxy.apply: %v", err)
	}
	if len(c.Content) > api.ProxyMaxContent {
		return fmt.Errorf("proxy.apply: the configuration exceeds %d bytes", api.ProxyMaxContent)
	}
	for _, l := range strings.Split(c.Content, "\n") {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(l, "{") || t == "admin" || strings.HasPrefix(t, "admin ") {
			return fmt.Errorf("proxy.apply: only site blocks are accepted (no global options, no admin endpoint)")
		}
	}
	return nil
}

// Run validates first, records the undo, then replaces and loads.
func (p *Proxy) Run(ctx context.Context, op *journal.Op, s api.Step) ([]machine.Owned, error) {
	if p.Runtime == nil {
		return nil, fault.New(fault.Unsupported, "the gateway is not configured (gateway section of the daemon configuration)")
	}
	var c api.ProxyApply
	if err := decodeStrict(s.Payload, &c); err != nil {
		return nil, err
	}
	conf := p.Runtime.Compose([]byte(c.Content))
	if err := p.Runtime.Validate(ctx, conf); err != nil {
		return nil, err
	}
	restore, err := op.BackupFile(p.Runtime.ConfigPath())
	if err != nil {
		return nil, err
	}
	// replayed in reverse: the file comes back first, then it is loaded
	if err := op.Undo(ctx, journal.NewStep(undoProxyReload, ""), restore); err != nil {
		return nil, err
	}
	if err := p.Runtime.Install(conf); err != nil {
		return nil, err
	}
	if err := p.Runtime.Load(ctx, conf); err != nil {
		return nil, err
	}
	return []machine.Owned{machine.Wrote(machine.KindProxyConfig, p.Runtime.ConfigPath(), "", conf)}, nil
}

// RegisterCompensators registers the reload of the restored file (none
// when there was no previous file).
func (p *Proxy) RegisterCompensators(j *journal.Journal) {
	journal.Compensate(j, undoProxyReload, func(ctx context.Context, _ string) error {
		if p.Runtime == nil {
			return nil
		}
		conf, _, err := p.Files.ReadFile(p.Runtime.ConfigPath(), api.ProxyMaxContent+4096)
		if errors.Is(err, fault.NotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		return p.Runtime.Load(ctx, conf)
	})
}
