package identity

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	did "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/identity"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

func (m *Module) groupOps() []module.OpDef {
	admin := policy.OpMeta{Mode: policy.ModeAuthorized}
	sys, w, r := module.SystemResource, module.Write, module.Read
	named := module.Named(policy.Account, func(p *api.AccountAttrSetParams) string { return p.Name })
	listed := module.Named(policy.Account, func(p *api.AccountAttrListParams) string { return p.Name })
	member := module.Named(policy.Account, func(p *api.IdentityGroupMemberParams) string { return p.Account })
	return []module.OpDef{
		{Op: api.OpIdentityGroupCreate, Meta: admin, Effect: w, Confirm: api.ConfirmStandard, Resource: sys, Handler: m.groupCreate},
		{Op: api.OpIdentityGroupList, Meta: admin, Effect: r, Resource: sys, Handler: m.groupList},
		{Op: api.OpIdentityGroupDelete, Meta: admin, Effect: w, Confirm: api.ConfirmCritical, Resource: sys, Handler: m.groupDelete},
		{Op: api.OpIdentityGroupMemberAdd, Meta: admin, Effect: w, Confirm: api.ConfirmStandard, Resource: member, Handler: m.groupMemberAdd},
		{Op: api.OpIdentityGroupMemberRemove, Meta: admin, Effect: w, Confirm: api.ConfirmStandard, Resource: member, Handler: m.groupMemberRemove},
		{Op: api.OpIdentityAccountAttrSet, Meta: admin, Effect: w, Confirm: api.ConfirmStandard, Resource: named, Handler: m.attrSet},
		{Op: api.OpIdentityAccountAttrList, Meta: admin, Effect: r, Resource: listed, Handler: m.attrList},
	}
}

func (m *Module) groupCreate(c *module.Call) (any, error) {
	p := c.Params.(*api.IdentityGroupCreateParams)
	if err := did.ValidName(p.Name, "group"); err != nil {
		return nil, err
	}
	if err := did.ValidNote(p.Note); err != nil {
		return nil, err
	}
	if err := m.Store.Write(c.Ctx, func(r Repo) error {
		return r.PutGroup(port.Group{Name: p.Name, Note: p.Note, CreatedAt: m.Env.Now().Unix()})
	}); err != nil {
		return nil, err
	}
	return api.OpResult{Text: api.Result("result.identity.group_created", "name", p.Name)}, nil
}

func (m *Module) groupList(c *module.Call) (any, error) {
	out := []api.IdentityGroupInfo{}
	err := m.Store.Read(c.Ctx, func(r Repo) error {
		gs, err := r.ListGroups()
		if err != nil {
			return err
		}
		all, err := r.AllGroupMembers()
		if err != nil {
			return err
		}
		for _, g := range gs {
			ms := all[g.Name]
			if ms == nil {
				ms = []string{}
			}
			out = append(out, api.IdentityGroupInfo{Name: g.Name, Note: g.Note, Members: ms, CreatedAt: g.CreatedAt})
		}
		return nil
	})
	return out, err
}

func (m *Module) groupDelete(c *module.Call) (any, error) {
	p := c.Params.(*api.NameParams)
	if err := did.ValidName(p.Name, "group"); err != nil {
		return nil, err
	}
	if err := m.Store.Write(c.Ctx, func(r Repo) error { return r.DeleteGroup(p.Name) }); err != nil {
		return nil, err
	}
	return api.OpResult{Text: api.Result("result.identity.group_deleted", "name", p.Name)}, nil
}

func (m *Module) groupMemberAdd(c *module.Call) (any, error) {
	p := c.Params.(*api.IdentityGroupMemberParams)
	if err := did.ValidName(p.Group, "group"); err != nil {
		return nil, err
	}
	if err := did.ValidName(p.Account, "account"); err != nil {
		return nil, err
	}
	if err := m.Store.Write(c.Ctx, func(r Repo) error {
		if _, err := r.Account(p.Account); err != nil {
			return err
		}
		return r.AddGroupMember(p.Group, p.Account)
	}); err != nil {
		return nil, err
	}
	return api.OpResult{Text: api.Result("result.identity.group_member_added", "account", p.Account, "group", p.Group)}, nil
}

func (m *Module) groupMemberRemove(c *module.Call) (any, error) {
	p := c.Params.(*api.IdentityGroupMemberParams)
	if err := did.ValidName(p.Group, "group"); err != nil {
		return nil, err
	}
	if err := did.ValidName(p.Account, "account"); err != nil {
		return nil, err
	}
	if err := m.Store.Write(c.Ctx, func(r Repo) error {
		if _, err := r.Account(p.Account); err != nil {
			return err
		}
		return r.RemoveGroupMember(p.Group, p.Account)
	}); err != nil {
		return nil, err
	}
	return api.OpResult{Text: api.Result("result.identity.group_member_removed", "account", p.Account, "group", p.Group)}, nil
}

func (m *Module) attrSet(c *module.Call) (any, error) {
	p := c.Params.(*api.AccountAttrSetParams)
	if err := did.ValidName(p.Name, "account"); err != nil {
		return nil, err
	}
	if err := did.ValidAttrKey(p.Key); err != nil {
		return nil, err
	}
	if err := did.ValidAttrValue(p.Value); err != nil {
		return nil, err
	}
	if err := m.Store.Write(c.Ctx, func(r Repo) error {
		if _, err := r.Account(p.Name); err != nil {
			return err
		}
		return r.SetAccountAttr(p.Name, p.Key, p.Value)
	}); err != nil {
		return nil, err
	}
	return api.OpResult{Text: api.Result("result.identity.account_attr_set", "name", p.Name, "key", p.Key)}, nil
}

func (m *Module) attrList(c *module.Call) (any, error) {
	p := c.Params.(*api.AccountAttrListParams)
	if err := did.ValidName(p.Name, "account"); err != nil {
		return nil, err
	}
	out := []api.AccountAttr{}
	err := m.Store.Read(c.Ctx, func(r Repo) error {
		if _, err := r.Account(p.Name); err != nil {
			return err
		}
		as, err := r.ListAccountAttrs(p.Name)
		if err != nil {
			return err
		}
		for _, a := range as {
			out = append(out, api.AccountAttr{Key: a.Key, Text: a.Value})
		}
		return nil
	})
	return out, err
}
