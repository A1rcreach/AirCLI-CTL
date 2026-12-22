package docker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Network and volume extensions (the operation contract declares them:
// internal/api Extensions, runtime docker).
const (
	extNetworkCreate     = "network.create"
	extNetworkRemove     = "network.remove"
	extNetworkConnect    = "network.connect"
	extNetworkDisconnect = "network.disconnect"
	extVolumeCreate      = "volume.create"
	extVolumeRemove      = "volume.remove"
)

// BuiltinNetworks are the engine's own networks (Docker's bridge, host
// and none, Podman's podman): never removed.
var BuiltinNetworks = []string{"bridge", "host", "none", "podman"}

// NetworkDrivers are the drivers network.create offers (the contract
// lists the same, api.ExtNetworkDrivers; a world test holds them equal).
var NetworkDrivers = []string{"bridge", "macvlan", "ipvlan"}

// ifaceRe is a host network interface name (IFNAMSIZ 16 with the NUL).
var ifaceRe = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)

type networkCreate struct {
	Network  string `json:"network"`
	Driver   string `json:"driver"`
	Internal bool   `json:"internal"`
	Subnet   string `json:"subnet"`
	Gateway  string `json:"gateway"`
	Parent   string `json:"parent"`
}

// check validates a network to create (bridge unless set).
func (p *networkCreate) check() error {
	if err := validate.EngineObjectName("network", p.Network); err != nil {
		return err
	}
	if p.Driver == "" {
		p.Driver = "bridge"
	}
	if !slices.Contains(NetworkDrivers, p.Driver) {
		return fault.User(fault.Invalid, "err.detail.docker.network_driver_is_not_one_of", map[string]string{"driver": fmt.Sprint(p.Driver), "value": fmt.Sprint(strings.Join(NetworkDrivers, ", "))}, "network driver %q is not one of %s", p.Driver, strings.Join(NetworkDrivers, ", "))
	}
	if slices.Contains(BuiltinNetworks, p.Network) {
		return fault.User(fault.Invalid, "err.detail.docker.network_is_the_engine_s_own", map[string]string{"network": fmt.Sprint(p.Network)}, "network %s is the engine's own", p.Network)
	}
	switch {
	case p.Driver == "bridge" && p.Parent != "":
		return fault.User(fault.Invalid, "err.detail.docker.bridge_network_parent_interface", nil, "a bridge network has no parent interface")
	case p.Driver != "bridge" && !ifaceRe.MatchString(p.Parent):
		return fault.User(fault.Invalid, "err.detail.docker.network_needs_parent_host_interface_got", map[string]string{"value": fmt.Sprint(p.Driver), "got": fmt.Sprint(p.Parent)}, "a %s network needs its parent host interface (got %q)", p.Driver, p.Parent)
	}
	if p.Subnet == "" {
		if p.Gateway != "" {
			return fault.User(fault.Invalid, "err.detail.docker.gateway_needs_subnet", nil, "a gateway needs its subnet")
		}
		return nil
	}
	pfx, err := netip.ParsePrefix(p.Subnet)
	if err != nil || pfx.Masked() != pfx {
		return fault.User(fault.Invalid, "err.detail.docker.subnet_network_cidr_form", map[string]string{"subnet": fmt.Sprint(p.Subnet)}, "subnet %q is not a network in CIDR form", p.Subnet)
	}
	if p.Gateway != "" {
		gw, err := netip.ParseAddr(p.Gateway)
		if err != nil || !pfx.Contains(gw) {
			return fault.User(fault.Invalid, "err.detail.gateway.is_not_an_address_in", map[string]string{"gateway": fmt.Sprint(p.Gateway), "value": fmt.Sprint(p.Subnet)}, "gateway %q is not an address in %s", p.Gateway, p.Subnet)
		}
	}
	return nil
}

type networkName struct {
	Network string `json:"network"`
}

type networkConnect struct {
	Name    string   `json:"name,omitempty"` // the service (the reference names its container)
	Network string   `json:"network"`
	Aliases []string `json:"aliases"`
}

type volumeName struct {
	Volume string `json:"volume"`
}

func netPath(name, rest string) string { return "/networks/" + url.PathEscape(name) + rest }
func volPath(name string) string       { return "/volumes/" + url.PathEscape(name) }

// networkAnswer is the part of GET /networks/{id} airctl reads.
type networkAnswer struct {
	Name       string
	Containers map[string]struct{ Name string }
}

func (b *Backend) network(ctx context.Context, name string) (networkAnswer, error) {
	var a networkAnswer
	return a, b.api().get(ctx, netPath(name, ""), 4<<20, &a)
}

// absent fails with Conflict when path names an object that exists.
func (b *Backend) absent(ctx context.Context, what, name, path string) error {
	err := b.api().get(ctx, path, 4<<20, &struct{}{})
	if err == nil {
		return fault.User(fault.Conflict, "err.detail.docker.exists_already", map[string]string{"name": fmt.Sprint(what), "value": fmt.Sprint(name)}, "%s %s exists already", what, name)
	}
	if errors.Is(err, fault.NotFound) {
		return nil
	}
	return err
}

// endpoints are the container's networks with its aliases on each.
func (b *Backend) endpoints(ctx context.Context, id string) (map[string][]string, error) {
	var a struct {
		NetworkSettings struct {
			Networks map[string]struct{ Aliases []string }
		}
	}
	if err := b.api().get(ctx, idPath(id, "/json"), 4<<20, &a); err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for n, ep := range a.NetworkSettings.Networks {
		var keep []string
		for _, al := range ep.Aliases {
			if !strings.HasPrefix(id, al) { // the engine's own alias, the short ID
				keep = append(keep, al)
			}
		}
		out[n] = keep
	}
	return out, nil
}

// volumeUserMap are the containers (names, sorted) that mount each
// volume, stopped ones included.
func (b *Backend) volumeUserMap(ctx context.Context) (map[string][]string, error) {
	var list []struct {
		Names  []string
		Mounts []struct{ Type, Name string }
	}
	if err := b.api().get(ctx, "/containers/json?all=1", 16<<20, &list); err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, c := range list {
		for _, m := range c.Mounts {
			if m.Type == "volume" && m.Name != "" && len(c.Names) > 0 {
				out[m.Name] = append(out[m.Name], strings.TrimPrefix(c.Names[0], "/"))
			}
		}
	}
	for v, u := range out {
		sort.Strings(u)
		out[v] = slices.Compact(u)
	}
	return out, nil
}

// volumeUsers are the containers that mount volume v.
func (b *Backend) volumeUsers(ctx context.Context, v string) ([]string, error) {
	m, err := b.volumeUserMap(ctx)
	return m[v], err
}

// objUndoOf is the undo of a network or volume write: a network or
// volume created is removed (it must not exist yet); a connection made
// is cut (the container must not be on the network yet); a
// disconnection is reconnected with the aliases the container had.
// Removing a network or volume has no undo (final).
func (b *Backend) objUndoOf(ctx context.Context, r *spi.Ref, name string, params []byte) ([]byte, error) {
	switch name {
	case extNetworkCreate:
		var p networkCreate
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		if err := p.check(); err != nil {
			return nil, err
		}
		if err := b.absent(ctx, "network", p.Network, netPath(p.Network, "")); err != nil {
			return nil, err
		}
		return json.Marshal(networkName{p.Network})
	case extVolumeCreate:
		var p volumeName
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		if err := validate.EngineObjectName("volume", p.Volume); err != nil {
			return nil, err
		}
		if err := b.absent(ctx, "volume", p.Volume, volPath(p.Volume)); err != nil {
			return nil, err
		}
		return json.Marshal(p)
	case extNetworkConnect, extNetworkDisconnect:
		c, err := object(r, name)
		if err != nil {
			return nil, err
		}
		var p networkConnect
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		if err := validate.EngineObjectName("network", p.Network); err != nil {
			return nil, err
		}
		eps, err := b.endpoints(ctx, c.ID)
		if err != nil {
			return nil, err
		}
		aliases, on := eps[p.Network]
		if name == extNetworkConnect && on {
			return nil, fault.User(fault.Conflict, "err.detail.docker.container_is_on_network_already", map[string]string{"container": fmt.Sprint(c.Name), "network": fmt.Sprint(p.Network)}, "container %s is on network %s already", c.Name, p.Network)
		}
		if name == extNetworkDisconnect && !on {
			return nil, fault.User(fault.Conflict, "err.detail.docker.container_is_not_on_network", map[string]string{"container": fmt.Sprint(c.Name), "network": fmt.Sprint(p.Network)}, "container %s is not on network %s", c.Name, p.Network)
		}
		return json.Marshal(networkConnect{Network: p.Network, Aliases: aliases})
	}
	return nil, nil
}

// objAct creates or removes a network or volume, or connects or
// disconnects the service's container.
func (b *Backend) objAct(ctx context.Context, r *spi.Ref, name string, params []byte) error {
	e := b.api()
	switch name {
	case extNetworkCreate:
		var p networkCreate
		if err := decode(params, &p); err != nil {
			return err
		}
		if err := p.check(); err != nil {
			return err
		}
		body := map[string]any{"Name": p.Network, "Driver": p.Driver, "Internal": p.Internal, "CheckDuplicate": true}
		if p.Subnet != "" {
			cfg := map[string]string{"Subnet": p.Subnet}
			if p.Gateway != "" {
				cfg["Gateway"] = p.Gateway
			}
			body["IPAM"] = map[string]any{"Driver": "default", "Config": []map[string]string{cfg}}
		}
		if p.Parent != "" {
			body["Options"] = map[string]string{"parent": p.Parent}
		}
		return e.call(ctx, http.MethodPost, "/networks/create", nil, body, ActTimeout, 64<<10, nil)
	case extNetworkRemove:
		var p networkName
		if err := decode(params, &p); err != nil {
			return err
		}
		if err := validate.EngineObjectName("network", p.Network); err != nil {
			return err
		}
		if slices.Contains(BuiltinNetworks, p.Network) {
			return fault.User(fault.SafetyCheck, "err.detail.docker.network_engine_s_own_stays", map[string]string{"network": fmt.Sprint(p.Network)}, "network %s is the engine's own; it stays", p.Network)
		}
		n, err := b.network(ctx, p.Network)
		if err != nil {
			return err
		}
		if len(n.Containers) > 0 {
			var users []string
			for _, c := range n.Containers {
				users = append(users, c.Name)
			}
			sort.Strings(users)
			return fault.User(fault.Conflict, "err.detail.docker.network_is_used_by", map[string]string{"network": fmt.Sprint(p.Network), "value": fmt.Sprint(strings.Join(users, ", "))}, "network %s is used by %s", p.Network, strings.Join(users, ", "))
		}
		return e.call(ctx, http.MethodDelete, netPath(p.Network, ""), nil, nil, ActTimeout, 64<<10, nil)
	case extVolumeCreate:
		var p volumeName
		if err := decode(params, &p); err != nil {
			return err
		}
		if err := validate.EngineObjectName("volume", p.Volume); err != nil {
			return err
		}
		return e.call(ctx, http.MethodPost, "/volumes/create", nil, map[string]any{"Name": p.Volume, "Driver": "local"}, ActTimeout, 64<<10, nil)
	case extVolumeRemove:
		var p volumeName
		if err := decode(params, &p); err != nil {
			return err
		}
		if err := validate.EngineObjectName("volume", p.Volume); err != nil {
			return err
		}
		users, err := b.volumeUsers(ctx, p.Volume)
		if err != nil {
			return err
		}
		if len(users) > 0 {
			return fault.User(fault.Conflict, "err.detail.docker.volume_is_used_by", map[string]string{"volume": fmt.Sprint(p.Volume), "value": fmt.Sprint(strings.Join(users, ", "))}, "volume %s is used by %s", p.Volume, strings.Join(users, ", "))
		}
		return e.call(ctx, http.MethodDelete, volPath(p.Volume), nil, nil, ActTimeout, 64<<10, nil)
	case extNetworkConnect, extNetworkDisconnect:
		c, err := object(r, name)
		if err != nil {
			return err
		}
		var p networkConnect
		if err := decode(params, &p); err != nil {
			return err
		}
		return b.connect(ctx, c.ID, name == extNetworkConnect, p)
	}
	return unknown(name)
}

// connect connects (on) or disconnects the container from p.Network.
func (b *Backend) connect(ctx context.Context, id string, on bool, p networkConnect) error {
	if err := validate.EngineObjectName("network", p.Network); err != nil {
		return err
	}
	for _, al := range p.Aliases {
		if err := validate.EngineObjectName("alias", al); err != nil {
			return err
		}
	}
	if !on {
		return b.api().call(ctx, http.MethodPost, netPath(p.Network, "/disconnect"), nil, map[string]any{"Container": id}, ActTimeout, 64<<10, nil)
	}
	body := map[string]any{"Container": id}
	if len(p.Aliases) > 0 {
		body["EndpointConfig"] = map[string]any{"Aliases": p.Aliases}
	}
	return b.api().call(ctx, http.MethodPost, netPath(p.Network, "/connect"), nil, body, ActTimeout, 64<<10, nil)
}

// objUndo takes a network or volume write back (gone already is fine).
func (b *Backend) objUndo(ctx context.Context, r *spi.Ref, name string, undo []byte) error {
	ok := func(err error) error {
		if errors.Is(err, fault.NotFound) {
			return nil
		}
		return err
	}
	switch name {
	case extNetworkCreate:
		var u networkName
		if err := jsonstrict.Decode(undo, &u); err != nil {
			return err
		}
		return ok(b.api().call(ctx, http.MethodDelete, netPath(u.Network, ""), nil, nil, ActTimeout, 64<<10, nil))
	case extVolumeCreate:
		var u volumeName
		if err := jsonstrict.Decode(undo, &u); err != nil {
			return err
		}
		return ok(b.api().call(ctx, http.MethodDelete, volPath(u.Volume), nil, nil, ActTimeout, 64<<10, nil))
	case extNetworkConnect, extNetworkDisconnect:
		c, err := object(r, name)
		if err != nil {
			return err
		}
		var u networkConnect
		if err := jsonstrict.Decode(undo, &u); err != nil {
			return err
		}
		return ok(b.connect(ctx, c.ID, name == extNetworkDisconnect, u))
	}
	return unknown(name)
}

// objDone tells whether a network or volume removal took effect.
func (b *Backend) objDone(ctx context.Context, name string, params []byte) (bool, error) {
	var path string
	switch name {
	case extNetworkRemove:
		var p networkName
		if err := decode(params, &p); err != nil {
			return false, err
		}
		path = netPath(p.Network, "")
	case extVolumeRemove:
		var p volumeName
		if err := decode(params, &p); err != nil {
			return false, err
		}
		path = volPath(p.Volume)
	default:
		return false, nil
	}
	err := b.api().get(ctx, path, 4<<20, &struct{}{})
	if errors.Is(err, fault.NotFound) {
		return true, nil
	}
	return false, err
}
