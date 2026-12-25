package backup

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

func authRead[P any](op api.Op, fn func(module.TypedCall[P]) (any, error)) module.OpDef {
	return module.Typed(module.OpDef{
		Op:       op,
		Meta:     api.OpMeta{Mode: api.ModeAuthorized},
		Effect:   module.Read,
		Resource: module.Kind(module.System),
	}, fn)
}

func authWrite[P any](op api.Op, fn func(module.TypedCall[P]) (any, error)) module.OpDef {
	return authWriteWithHostCap(op, nil, fn)
}

func authWriteWithHostCap[P any](op api.Op, hc module.HostCapRequirement, fn func(module.TypedCall[P]) (any, error)) module.OpDef {
	return module.Typed(module.OpDef{
		Op:       op,
		Meta:     api.OpMeta{Mode: api.ModeAuthorized},
		Effect:   module.Write,
		Confirm:  api.ConfirmStandard,
		Resource: module.Kind(module.System),
		HostCap:  hc,
	}, fn)
}

func authCritical[P any](op api.Op, fn func(module.TypedCall[P]) (any, error)) module.OpDef {
	return module.Typed(module.OpDef{
		Op:       op,
		Meta:     api.OpMeta{Mode: api.ModeAuthorized},
		Effect:   module.Write,
		Confirm:  api.ConfirmCritical,
		Resource: module.Kind(module.System),
	}, fn)
}

// readOne builds a typed show handler: single read tx + NotFound + pure DTO projection.
func readOne[E, R any](
	store port.UnitOfWork[port.BackupRepo],
	kind string,
	get func(port.BackupRepo, string) (E, bool, error),
	project func(E) R,
) func(module.TypedCall[api.BackupIDParams]) (any, error) {
	return func(c module.TypedCall[api.BackupIDParams]) (any, error) {
		var entity E
		var ok bool
		if err := store.Read(c.Ctx, func(r port.BackupRepo) error {
			var err error
			entity, ok, err = get(r, c.Params.ID)
			return err
		}); err != nil {
			return nil, err
		}
		if !ok {
			return nil, fault.New(fault.NotFound, "backup %s %q not found", kind, c.Params.ID)
		}
		return project(entity), nil
	}
}

// readList builds a typed list handler: single read tx + slice projection + wrapper.
func readList[P, E, DTO, Res any](
	store port.UnitOfWork[port.BackupRepo],
	list func(port.BackupRepo, P) ([]E, error),
	project func(E) DTO,
	wrap func([]DTO) Res,
) func(module.TypedCall[P]) (any, error) {
	return func(c module.TypedCall[P]) (any, error) {
		var entities []E
		if err := store.Read(c.Ctx, func(r port.BackupRepo) error {
			var err error
			entities, err = list(r, *c.Params)
			return err
		}); err != nil {
			return nil, err
		}
		out := make([]DTO, 0, len(entities))
		for _, e := range entities {
			out = append(out, project(e))
		}
		return wrap(out), nil
	}
}

// writeTransition builds a typed ID-based state transition handler with post-commit hooks.
func writeTransition[E, R any](
	store port.UnitOfWork[port.BackupRepo],
	mutate func(port.BackupRepo, string) (E, error),
	project func(E) R,
	hooks ...func(context.Context, E),
) func(module.TypedCall[api.BackupIDParams]) (any, error) {
	return func(c module.TypedCall[api.BackupIDParams]) (any, error) {
		var entity E
		if err := store.Write(c.Ctx, func(r port.BackupRepo) error {
			var err error
			entity, err = mutate(r, c.Params.ID)
			return err
		}); err != nil {
			return nil, err
		}
		for _, hook := range hooks {
			if hook != nil {
				hook(c.Ctx, entity)
			}
		}
		return project(entity), nil
	}
}
