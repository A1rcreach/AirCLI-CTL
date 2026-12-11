package wiring

// Assembly from declarations: every part declares its module.Contract;
// assemble orders construction by Requires → Provides (topological sort),
// refuses a missing or duplicate provider and any cycle, and gives each
// part's build function only the interfaces it declared it requires.

import (
	"fmt"
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
)

// part is one buildable component: its contract and how to build it.
// build receives the provided values it may ask for (need) and returns
// the component, which must implement every interface it provides.
type part struct {
	contract module.Contract
	build    func(r *registry) any
}

// registry holds what built parts provide.
type registry struct {
	provided map[module.Name]any
	building *module.Contract
	built    map[string]any // module name → component
}

// need returns the provided value name as T. Asking for a name the
// building part did not declare, or one whose provider has the wrong
// type, is a wiring bug and panics (Build turns it into an error).
func need[T any](r *registry, name module.Name) T {
	if !slices.Contains(r.building.Requires, name) {
		panic(fmt.Sprintf("%s needs %s but does not declare it", r.building.Module, name))
	}
	v, ok := r.provided[name].(T)
	if !ok {
		panic(fmt.Sprintf("%s: provider of %s has type %T, want %T", r.building.Module, name, r.provided[name], *new(T)))
	}
	return v
}

// order sorts parts so every provider is built before its consumers.
func order(parts []part) ([]part, error) {
	provider := map[module.Name]int{}
	var problems []string
	for i, p := range parts {
		for _, n := range p.contract.Provides {
			if j, dup := provider[n]; dup {
				problems = append(problems, fmt.Sprintf("%s is provided by both %s and %s", n, parts[j].contract.Module, p.contract.Module))
			}
			provider[n] = i
		}
	}
	for _, p := range parts {
		for _, n := range p.contract.Requires {
			if _, ok := provider[n]; !ok {
				problems = append(problems, fmt.Sprintf("%s requires %s, which nothing provides", p.contract.Module, n))
			}
		}
	}
	if len(problems) > 0 {
		return nil, fmt.Errorf("module contracts: %s", strings.Join(problems, "; "))
	}
	const (
		unseen = iota
		visiting
		done
	)
	state := make([]int, len(parts))
	var out []part
	var path []string
	var visit func(i int) error
	visit = func(i int) error {
		switch state[i] {
		case done:
			return nil
		case visiting:
			start := slices.Index(path, parts[i].contract.Module)
			return fmt.Errorf("module contracts: dependency cycle %s → %s", strings.Join(path[start:], " → "), parts[i].contract.Module)
		}
		state[i] = visiting
		path = append(path, parts[i].contract.Module)
		for _, n := range parts[i].contract.Requires {
			if err := visit(provider[n]); err != nil {
				return err
			}
		}
		path = path[:len(path)-1]
		state[i] = done
		out = append(out, parts[i])
		return nil
	}
	for i := range parts {
		if err := visit(i); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// assemble builds parts in dependency order.
func assemble(parts []part) (built map[string]any, err error) {
	sorted, err := order(parts)
	if err != nil {
		return nil, err
	}
	r := &registry{provided: map[module.Name]any{}, built: map[string]any{}}
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("module contracts: %v", p)
		}
	}()
	for i := range sorted {
		p := &sorted[i]
		r.building = &p.contract
		v := p.build(r)
		r.built[p.contract.Module] = v
		for _, n := range p.contract.Provides {
			r.provided[n] = v
		}
	}
	return r.built, nil
}
