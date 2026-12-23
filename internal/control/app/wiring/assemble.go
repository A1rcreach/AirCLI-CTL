package wiring

// Contract-driven topological assembly for the control plane (mirrors
// internal/app/wiring/assemble.go): every part declares its module.Contract;
// assemble sorts parts with Kahn's algorithm, rejects missing/duplicate
// providers and dependency cycles, and grants each part's build function ONLY
// the capabilities it declared in Requires via need[T].

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
)

type part struct {
	contract module.Contract
	build    func(r *registry) any
}

type registry struct {
	provided map[string]any
	building *module.Contract
	built    map[string]any
}

// provide binds one capability name to its value for the currently building part.
func (r *registry) provide(name string, v any) {
	if !slices.Contains(r.building.Provides, name) {
		panic(fmt.Sprintf("%s provides %s without declaring it", r.building.Name, name))
	}
	r.provided[name] = v
}

// need returns the provided value name as T. Asking for a capability not
// declared in Requires, or with a mismatched type, is a wiring bug and panics
// (assemble converts panics into explicit startup errors).
func need[T any](r *registry, name string) T {
	if !slices.Contains(r.building.Requires, name) {
		panic(fmt.Sprintf("%s needs %s but does not declare it", r.building.Name, name))
	}
	v, ok := r.provided[name]
	if !ok {
		panic(fmt.Sprintf("%s: missing provider value for %s", r.building.Name, name))
	}
	if v == nil {
		var zero T
		return zero
	}
	typed, ok := v.(T)
	if !ok {
		panic(fmt.Sprintf("%s: provider of %s has type %T, want %T", r.building.Name, name, v, *new(T)))
	}
	return typed
}

// orderParts performs Kahn topological sorting over parts using Requires → Provides.
// Returns an explicit error for duplicate providers, missing providers, or cycles.
func orderParts(parts []part) ([]part, error) {
	byName := make(map[string]int, len(parts))
	providers := map[string]int{}
	owners := map[string]string{}
	var problems []string

	for i, p := range parts {
		if p.contract.Name == "" {
			problems = append(problems, "part has empty contract name")
			continue
		}
		if _, dup := byName[p.contract.Name]; dup {
			problems = append(problems, "duplicate contract: "+p.contract.Name)
			continue
		}
		byName[p.contract.Name] = i
		for _, owned := range p.contract.Owns {
			if prev, dup := owners[owned]; dup {
				problems = append(problems, fmt.Sprintf("data %s owned by both %s and %s", owned, prev, p.contract.Name))
			} else {
				owners[owned] = p.contract.Name
			}
		}
		for _, cap := range p.contract.Provides {
			if j, dup := providers[cap]; dup {
				problems = append(problems, fmt.Sprintf("capability %s provided by both %s and %s", cap, parts[j].contract.Name, p.contract.Name))
			} else {
				providers[cap] = i
			}
		}
	}

	inDegree := make([]int, len(parts))
	dependents := make([][]int, len(parts))
	for i, p := range parts {
		seenEdge := map[int]bool{}
		for _, req := range p.contract.Requires {
			j, ok := providers[req]
			if !ok {
				problems = append(problems, fmt.Sprintf("%s requires missing capability %s", p.contract.Name, req))
				continue
			}
			if !seenEdge[j] {
				seenEdge[j] = true
				inDegree[i]++
				dependents[j] = append(dependents[j], i)
			}
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return nil, fmt.Errorf("control contracts: %s", strings.Join(problems, "; "))
	}

	// Deterministic Kahn queue (lexicographic order among zero-indegree parts).
	var ready []int
	for i := range parts {
		if inDegree[i] == 0 {
			ready = append(ready, i)
		}
	}
	sort.Slice(ready, func(a, b int) bool { return parts[ready[a]].contract.Name < parts[ready[b]].contract.Name })

	sorted := make([]part, 0, len(parts))
	for len(ready) > 0 {
		idx := ready[0]
		ready = ready[1:]
		sorted = append(sorted, parts[idx])
		for _, dep := range dependents[idx] {
			inDegree[dep]--
			if inDegree[dep] == 0 {
				ready = append(ready, dep)
			}
		}
		sort.Slice(ready, func(a, b int) bool { return parts[ready[a]].contract.Name < parts[ready[b]].contract.Name })
	}

	if len(sorted) != len(parts) {
		var stuck []string
		for i, deg := range inDegree {
			if deg > 0 {
				stuck = append(stuck, parts[i].contract.Name)
			}
		}
		sort.Strings(stuck)
		return nil, fmt.Errorf("control contracts: dependency cycle involving %s", strings.Join(stuck, ", "))
	}
	return sorted, nil
}

func assembleParts(parts []part) (reg *registry, err error) {
	sorted, err := orderParts(parts)
	if err != nil {
		return nil, err
	}
	reg = &registry{provided: map[string]any{}, built: map[string]any{}}
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("control wiring: %v", p)
		}
	}()
	for i := range sorted {
		p := &sorted[i]
		reg.building = &p.contract
		v := p.build(reg)
		reg.built[p.contract.Name] = v
		if len(p.contract.Provides) == 1 {
			if _, already := reg.provided[p.contract.Provides[0]]; !already && v != nil {
				reg.provided[p.contract.Provides[0]] = v
			}
		}
		for _, cap := range p.contract.Provides {
			if _, ok := reg.provided[cap]; !ok {
				panic(fmt.Sprintf("%s declared capability %s but never provided it", p.contract.Name, cap))
			}
		}
	}
	return reg, nil
}

func partOf[T any](reg *registry, name string) T {
	v, ok := reg.built[name].(T)
	if !ok {
		panic(fmt.Sprintf("built part %s has type %T, want %T", name, reg.built[name], *new(T)))
	}
	return v
}
