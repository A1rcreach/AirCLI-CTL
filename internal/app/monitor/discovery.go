package monitor

import (
	"context"
	"encoding/json"
	"path"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

const discoveryRootsMetaKey = "monitor.discovery_directories"

func (m *Module) discoveryConfigGet(c *module.Call) (any, error) {
	dirs, err := m.loadRoots(c.Ctx)
	if err != nil {
		return nil, err
	}
	if dirs == nil {
		dirs = []string{}
	}
	return api.DiscoveryConfigResult{Directories: dirs}, nil
}

func (m *Module) discoveryConfigSet(c *module.Call) (any, error) {
	p := c.Params.(*api.DiscoveryConfigParams)
	dirs := make([]string, 0, len(p.Directories))
	seen := map[string]bool{}
	for _, d := range p.Directories {
		if d == "" {
			continue
		}
		if err := validate.AbsPath(d); err != nil {
			return nil, fault.New(fault.Invalid, "directory must be an absolute path: %s", d)
		}
		d = path.Clean(d)
		if seen[d] {
			continue
		}
		seen[d] = true
		dirs = append(dirs, d)
	}
	if len(dirs) > 32 {
		return nil, fault.New(fault.Invalid, "at most 32 extra discovery directories")
	}
	raw, err := json.Marshal(dirs)
	if err != nil {
		return nil, err
	}
	if err := m.Store.Write(c.Ctx, func(tx Repo) error {
		return tx.PutMeta(discoveryRootsMetaKey, string(raw))
	}); err != nil {
		return nil, err
	}
	m.rootsMu.Lock()
	m.ExtraRoots = append([]string(nil), dirs...)
	m.rootsMu.Unlock()
	return api.DiscoveryConfigResult{Directories: dirs}, nil
}

func (m *Module) loadRoots(ctx context.Context) ([]string, error) {
	m.rootsMu.Lock()
	defer m.rootsMu.Unlock()
	if m.rootsLoaded {
		return append([]string(nil), m.ExtraRoots...), nil
	}
	var raw string
	err := m.Store.Read(ctx, func(tx Repo) error {
		var err error
		raw, err = tx.GetMeta(discoveryRootsMetaKey)
		return err
	})
	if err != nil {
		return nil, err
	}
	if raw == "" {
		m.ExtraRoots = []string{}
		m.rootsLoaded = true
		return []string{}, nil
	}
	var dirs []string
	if err := json.Unmarshal([]byte(raw), &dirs); err != nil {
		return nil, err
	}
	if dirs == nil {
		dirs = []string{}
	}
	m.ExtraRoots = dirs
	m.rootsLoaded = true
	return append([]string(nil), dirs...), nil
}
