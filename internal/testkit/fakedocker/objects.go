package fakedocker

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"
)

// serveObjects answers the network and volume writes: networks create,
// inspect, delete, connect and disconnect; volumes create, inspect and
// delete (409 for one a container uses).
func (e *Engine) serveObjects(w http.ResponseWriter, r *http.Request, path string) bool {
	switch {
	case path == "/networks/create" && r.Method == http.MethodPost:
		var body struct {
			Name, Driver    string
			Internal        bool
			Labels, Options map[string]string
			IPAM            struct {
				Config []struct{ Subnet, Gateway string }
			}
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil || body.Name == "" {
			fail(w, http.StatusBadRequest, "bad network")
			return true
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		if slices.ContainsFunc(e.st.Networks, func(n Network) bool { return n.Name == body.Name }) {
			fail(w, http.StatusConflict, "network with name "+body.Name+" already exists")
			return true
		}
		n := Network{ID: ID("net-" + body.Name), Name: body.Name, Driver: body.Driver, Scope: "local", Internal: body.Internal,
			Created: time.Now().UTC().Format(time.RFC3339Nano), Labels: body.Labels, Options: body.Options}
		for _, c := range body.IPAM.Config {
			n.Subnets = append(n.Subnets, Subnet{Subnet: c.Subnet, Gateway: c.Gateway})
		}
		e.st.Networks = append(e.st.Networks, n)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": n.ID, "Warning": ""})
	case strings.HasPrefix(path, "/networks/"):
		name, what, _ := strings.Cut(strings.TrimPrefix(path, "/networks/"), "/")
		e.mu.Lock()
		defer e.mu.Unlock()
		i := slices.IndexFunc(e.st.Networks, func(n Network) bool { return n.Name == name || n.ID == name })
		if i < 0 {
			fail(w, http.StatusNotFound, "network "+name+" not found")
			return true
		}
		n := e.st.Networks[i]
		users := map[string]any{}
		for _, c := range e.st.Containers {
			if slices.Contains(c.Networks, n.Name) {
				users[c.ID] = map[string]string{"Name": c.Name}
			}
		}
		switch {
		case what == "" && r.Method == http.MethodGet:
			answer(w, networkAnswer(n, users))
		case what == "" && r.Method == http.MethodDelete:
			if len(users) > 0 {
				fail(w, http.StatusForbidden, "error while removing network: network "+n.Name+" has active endpoints")
				return true
			}
			e.st.Networks = slices.Delete(e.st.Networks, i, i+1)
			w.WriteHeader(http.StatusNoContent)
		case (what == "connect" || what == "disconnect") && r.Method == http.MethodPost:
			var body struct{ Container string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			j := slices.IndexFunc(e.st.Containers, func(c Container) bool { return c.ID == body.Container || c.Name == body.Container })
			if j < 0 {
				fail(w, http.StatusNotFound, "No such container: "+body.Container)
				return true
			}
			c := &e.st.Containers[j]
			on := slices.Contains(c.Networks, n.Name)
			switch {
			case what == "connect" && on:
				fail(w, http.StatusForbidden, "endpoint with name "+c.Name+" already exists in network "+n.Name)
				return true
			case what == "disconnect" && !on:
				fail(w, http.StatusForbidden, "container "+c.ID+" is not connected to network "+n.Name)
				return true
			case what == "connect":
				c.Networks = append(c.Networks, n.Name)
			default:
				c.Networks = slices.DeleteFunc(c.Networks, func(s string) bool { return s == n.Name })
			}
			w.WriteHeader(http.StatusOK)
		default:
			fail(w, http.StatusNotFound, "page not found")
		}
	case path == "/volumes/create" && r.Method == http.MethodPost:
		var body struct {
			Name, Driver       string
			Labels, DriverOpts map[string]string
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil || body.Name == "" {
			fail(w, http.StatusBadRequest, "bad volume")
			return true
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		v := Volume{Name: body.Name, Driver: "local", Mountpoint: "/var/lib/docker/volumes/" + body.Name + "/_data",
			CreatedAt: time.Now().UTC().Format(time.RFC3339), Labels: body.Labels, Options: body.DriverOpts}
		if !slices.ContainsFunc(e.st.Volumes, func(x Volume) bool { return x.Name == body.Name }) {
			e.st.Volumes = append(e.st.Volumes, v)
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"Name": v.Name, "Driver": v.Driver, "Mountpoint": v.Mountpoint})
	case strings.HasPrefix(path, "/volumes/") && (r.Method == http.MethodGet || r.Method == http.MethodDelete):
		name := strings.TrimPrefix(path, "/volumes/")
		e.mu.Lock()
		defer e.mu.Unlock()
		i := slices.IndexFunc(e.st.Volumes, func(v Volume) bool { return v.Name == name })
		if i < 0 {
			fail(w, http.StatusNotFound, "get "+name+": no such volume")
			return true
		}
		if r.Method == http.MethodGet {
			answer(w, volumeAnswer(e.st.Volumes[i]))
			return true
		}
		for _, c := range e.st.Containers {
			if slices.ContainsFunc(c.Mounts, func(m Mount) bool { return m.Type == "volume" && m.Name == name }) {
				fail(w, http.StatusConflict, "remove "+name+": volume is in use - ["+c.ID+"]")
				return true
			}
		}
		e.st.Volumes = slices.Delete(e.st.Volumes, i, i+1)
		w.WriteHeader(http.StatusNoContent)
	default:
		return false
	}
	return true
}

// networkAnswer is a network as the engine reports it (users, when
// given, are its Containers: the inspect form).
func networkAnswer(n Network, users map[string]any) map[string]any {
	pools := []map[string]string{}
	for _, s := range n.Subnets {
		pools = append(pools, map[string]string{"Subnet": s.Subnet, "Gateway": s.Gateway})
	}
	out := map[string]any{"Id": n.ID, "Name": n.Name, "Driver": n.Driver, "Scope": n.Scope, "Internal": n.Internal,
		"Created": n.Created, "Labels": n.Labels, "Options": n.Options, "IPAM": map[string]any{"Driver": "default", "Config": pools}}
	if users != nil {
		out["Containers"] = users
	}
	return out
}

// volumeAnswer is a volume as the engine reports it.
func volumeAnswer(v Volume) map[string]any {
	return map[string]any{"Name": v.Name, "Driver": v.Driver, "Scope": "local", "Mountpoint": v.Mountpoint, "CreatedAt": v.CreatedAt,
		"Labels": v.Labels, "Options": v.Options}
}

// versionAnswer is /version as the flavor answers it: Docker's
// Components start with Engine, Podman's with "Podman Engine" (measured
// on Podman 5.4.2, which also adds Conmon and the OCI runtime).
func versionAnswer(o Options) map[string]any {
	name := "Engine"
	if o.Flavor == "podman" {
		name = "Podman Engine"
	}
	return map[string]any{"Version": o.Version, "ApiVersion": o.APIVersion, "MinAPIVersion": o.MinAPIVersion, "Os": "linux",
		"Components": []map[string]any{{"Name": name, "Version": o.Version, "Details": map[string]string{"ApiVersion": o.APIVersion}}}}
}
