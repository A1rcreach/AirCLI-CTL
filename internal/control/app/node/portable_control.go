package node

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/gateway"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	dpol "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
)

// ControlPortable extracts and applies portable objects from the local control DB.
type ControlPortable struct {
	Clock   clock.Clock
	Policy  port.UnitOfWork[port.PolicyRepo]
	Setting port.UnitOfWork[port.SettingRepo]
	Gateway port.UnitOfWork[port.GatewayRepo]
}

type roleTemplateBody struct {
	Name    string      `json:"name"`
	Rules   []dpol.Rule `json:"rules"`
	Version int64       `json:"n"`
}

func (p *ControlPortable) Extract(ctx context.Context, refs []dn.SyncObjectRef) (dn.PortablePayload, error) {
	var out dn.PortablePayload
	for _, r := range refs {
		switch r.Kind {
		case "role_template":
			var body json.RawMessage
			err := p.Policy.Read(ctx, func(repo port.PolicyRepo) error {
				vers, err := repo.Versions(r.Name)
				if err != nil {
					return err
				}
				if len(vers) == 0 {
					return fault.User(fault.NotFound, "err.detail.access.role_has_no_versions", map[string]string{"role": fmt.Sprint(r.Name)}, "role %s has no versions", r.Name)
				}
				v := vers[len(vers)-1]
				b, err := json.Marshal(roleTemplateBody{Name: r.Name, Rules: v.Rules, Version: v.Version})
				body = b
				return err
			})
			if err != nil {
				return out, err
			}
			out.Objects = append(out.Objects, dn.PortableObject{Kind: r.Kind, Name: r.Name, Body: body})
		case "setting_policy":
			var body json.RawMessage
			err := p.Setting.Read(ctx, func(repo port.SettingRepo) error {
				list, err := repo.ListSettingPolicies()
				if err != nil {
					return err
				}
				for _, s := range list {
					if s.Key == r.Name {
						b, err := json.Marshal(s)
						body = b
						return err
					}
				}
				return fault.User(fault.NotFound, "err.detail.node.setting_policy", map[string]string{"policy": fmt.Sprint(r.Name)}, "setting policy %s", r.Name)
			})
			if err != nil {
				return out, err
			}
			out.Objects = append(out.Objects, dn.PortableObject{Kind: r.Kind, Name: r.Name, Body: body})
		case "gateway_site_def":
			var body json.RawMessage
			err := p.Gateway.Read(ctx, func(repo port.GatewayRepo) error {
				site, err := repo.GetSite(r.Name)
				if err != nil {
					return err
				}
				b, err := json.Marshal(site)
				body = b
				return err
			})
			if err != nil {
				return out, err
			}
			out.Objects = append(out.Objects, dn.PortableObject{Kind: r.Kind, Name: r.Name, Body: body})
		default:
			return out, fault.User(fault.Invalid, "err.detail.node.unknown_portable_kind", map[string]string{"kind": fmt.Sprint(r.Kind)}, "unknown portable kind %s", r.Kind)
		}
	}
	return out, nil
}

func (p *ControlPortable) Apply(ctx context.Context, payload dn.PortablePayload, conflict dn.ConflictPolicy) error {
	for _, o := range payload.Objects {
		switch o.Kind {
		case "role_template":
			var body roleTemplateBody
			if err := jsonstrict.Decode(o.Body, &body); err != nil {
				return err
			}
			err := p.Policy.Write(ctx, func(repo port.PolicyRepo) error {
				_, err := repo.Role(body.Name)
				exists := err == nil
				if exists && conflict == dn.ConflictReject {
					return fault.User(fault.Conflict, "err.detail.node.exists", map[string]string{"kind": "role", "name": fmt.Sprint(body.Name)}, "role %s exists", body.Name)
				}
				if !exists {
					return repo.CreateRole(port.Role{Name: body.Name}, port.RoleVersion{Role: body.Name, Version: 1, Rules: body.Rules})
				}
				cur, err := repo.Versions(body.Name)
				if err != nil {
					return err
				}
				n := int64(1)
				if len(cur) > 0 {
					n = cur[len(cur)-1].Version + 1
				}
				return repo.AddVersion(port.RoleVersion{Role: body.Name, Version: n, Rules: body.Rules})
			})
			if err != nil {
				return err
			}
		case "setting_policy":
			var row port.SettingLock
			if err := jsonstrict.Decode(o.Body, &row); err != nil {
				return err
			}
			if err := p.Setting.Write(ctx, func(repo port.SettingRepo) error {
				return repo.PutSettingPolicy(row)
			}); err != nil {
				return err
			}
		case "gateway_site_def":
			var site gateway.Site
			if err := jsonstrict.Decode(o.Body, &site); err != nil {
				return err
			}
			if err := p.Gateway.Write(ctx, func(repo port.GatewayRepo) error {
				if conflict == dn.ConflictReject {
					if _, err := repo.GetSite(o.Name); err == nil {
						return fault.User(fault.Conflict, "err.detail.node.site_exists", map[string]string{"site": fmt.Sprint(o.Name)}, "site %s exists", o.Name)
					}
				}
				return repo.PutSite(site, p.Clock.Now().Unix())
			}); err != nil {
				return err
			}
		default:
			return fault.User(fault.Invalid, "err.detail.node.unknown_portable_kind", map[string]string{"kind": fmt.Sprint(o.Kind)}, "unknown portable kind %s", o.Kind)
		}
	}
	return nil
}
