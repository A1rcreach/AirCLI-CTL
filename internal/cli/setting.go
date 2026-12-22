package cli

import (
	"encoding/json"
	"sort"
	"strconv"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/spf13/cobra"
)

// jsonValue is a VALUE argument as JSON: taken as is when it parses
// (1200, true, ["name","phase"]), as a JSON string otherwise (dark).
func jsonValue(s string) json.RawMessage {
	if json.Valid([]byte(s)) {
		return json.RawMessage(s)
	}
	b, _ := json.Marshal(s)
	return b
}

// settingCmd is the configuration items: your own user values, the system
// values and the policies on user items (setting.*).
func (e *env) settingCmd() *cobra.Command {
	catalog := &cobra.Command{Use: "catalog", Short: "every configuration item: scope, type, range and default", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.SettingCatalogResult
			return e.call(api.OpSettingCatalog, api.SettingCatalogParams{}, &r, func() {
				var rows [][]string
				for _, it := range r.Items {
					rng := ""
					switch {
					case it.Min != nil:
						rng = e.cat.T("cli.status.setting.range", map[string]string{"min": strconv.FormatInt(*it.Min, 10), "max": strconv.FormatInt(*it.Max, 10), "step": strconv.FormatInt(*it.Step, 10)})
					case len(it.Values) > 0:
						b, _ := json.Marshal(it.Values)
						rng = string(b)
					}
					rows = append(rows, []string{it.Key, it.Scope, it.Category, it.Kind, rng, string(it.Default), it.Text[e.cat.Locale].Title})
				}
				e.table("cli.table.setting.catalog", rows)
			})
		}}
	show := &cobra.Command{Use: "show", Short: "the values in force for your account, the ones you set and the administrators' policies", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.SettingShowResult
			return e.call(api.OpSettingShow, api.Empty{}, &r, func() {
				keys := make([]string, 0, len(r.Effective))
				for k := range r.Effective {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				var rows [][]string
				for _, k := range keys {
					mine, pol := "", ""
					if v, ok := r.Values[k]; ok {
						mine = string(v)
					}
					if p, ok := r.Locks[k]; ok {
						if len(p.Lock) > 0 {
							pol = "locked " + string(p.Lock)
						}
						if p.Floor != nil {
							pol += " floor " + strconv.FormatInt(*p.Floor, 10)
						}
						pol += " (" + p.UpdatedBy + ")"
					}
					rows = append(rows, []string{k, string(r.Effective[k]), mine, pol})
				}
				e.table("cli.table.setting.show", rows)
				e.say("cli.status.setting.account", map[string]string{"account": r.Account, "revision": strconv.FormatInt(r.Revision, 10)})
			})
		}}
	written := func(op api.Op, params any) error {
		var r api.SettingWriteResult
		return e.call(op, params, &r, func() {
			e.say("cli.status.setting.saved", map[string]string{"revision": strconv.FormatInt(r.Revision, 10)})
		})
	}
	set := &cobra.Command{Use: "set KEY VALUE", Short: "set one of your own values (VALUE is JSON, or a bare word for a choice)", Args: cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, a []string) error {
			return written(api.OpSettingSet, api.SettingSetParams{Key: a[0], Value: jsonValue(a[1])})
		}}
	reset := &cobra.Command{Use: "reset [KEY...]", Short: "go back to the defaults for the keys (all of your values without one)", Args: cobra.ArbitraryArgs,
		RunE: func(_ *cobra.Command, a []string) error {
			return written(api.OpSettingReset, api.SettingResetParams{Keys: append([]string{}, a...)})
		}}
	sysShow := &cobra.Command{Use: "show", Short: "every system item's value (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.SettingSystemShowResult
			return e.call(api.OpSettingSystemShow, api.Empty{}, &r, func() {
				var rows [][]string
				for _, s := range r.Items {
					by := "default"
					if s.UpdatedBy != "" {
						by = s.UpdatedBy
					}
					rows = append(rows, []string{s.Key, string(s.Current), string(s.Default), by})
				}
				e.table("cli.table.setting.system", rows)
			})
		}}
	sysSet := e.yesFlag(&cobra.Command{Use: "set KEY VALUE", Short: "change a system value; it is in force at once (admin)", Args: cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, a []string) error {
			if err := e.confirm("cli.confirm.setting.system.set", map[string]string{"key": a[0], "value": a[1]}); err != nil {
				return err
			}
			var r api.SystemSettingValue
			return e.call(api.OpSettingSystemSet, api.SettingSetParams{Key: a[0], Value: jsonValue(a[1])}, &r, func() {
				e.say("cli.status.setting.now", map[string]string{"key": r.Key, "value": string(r.Current)})
			})
		}})
	var lock string
	var floor int64
	polSet := e.yesFlag(&cobra.Command{Use: "set KEY", Short: "lock a user item for every account or set its floor (admin)", Args: cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, a []string) error {
			p := api.SettingLockSetParams{Key: a[0]}
			if c.Flags().Changed("lock") {
				p.Lock = jsonValue(lock)
			}
			if c.Flags().Changed("floor") {
				p.Floor = &floor
			}
			if err := e.confirm("cli.confirm.setting.lock.set", map[string]string{"key": a[0]}); err != nil {
				return err
			}
			var r api.SettingLockResult
			return e.call(api.OpSettingLockSet, p, &r, func() { e.say("cli.status.setting.policy", map[string]string{"key": r.Key}) })
		}})
	polSet.Flags().StringVar(&lock, "lock", "", "the value every account gets (JSON, or a bare word for a choice)")
	polSet.Flags().Int64Var(&floor, "floor", 0, "the lowest value in force")
	polClear := e.yesFlag(&cobra.Command{Use: "clear KEY", Short: "drop the policy of a user item (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpSettingLockClear, api.SettingKeyParams{Key: a[0]}, "cli.confirm.setting.lock.clear", map[string]string{"key": a[0]})
		}})
	return group("setting", "configuration items: your own values, system values, policies",
		catalog, show, set, reset,
		group("system", "system values (admin)", sysShow, sysSet),
		group("lock", "administrators' locks on account items", polSet, polClear))
}
