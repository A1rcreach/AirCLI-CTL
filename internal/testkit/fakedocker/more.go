package fakedocker

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// serveMore answers the writes beyond start, stop and restart and the
// image and disk endpoints; false: not one of them.
func (e *Engine) serveMore(w http.ResponseWriter, r *http.Request, path string) bool {
	if e.serveObjects(w, r, path) || e.serveExec(w, r, path) || e.serveArchive(w, r, path) {
		return true
	}
	q := r.URL.Query()
	switch {
	case path == "/info":
		e.mu.Lock()
		root := e.opts.RootDir
		e.mu.Unlock()
		answer(w, map[string]any{"DockerRootDir": root, "Driver": "overlay2"})
	case path == "/system/df":
		e.df(w)
	case path == "/containers/create" && r.Method == http.MethodPost:
		e.create(w, r, q.Get("name"))
	case path == "/images/create" && r.Method == http.MethodPost:
		e.pull(w, r, q.Get("fromImage"), q.Get("tag"))
	case path == "/images/prune" && r.Method == http.MethodPost:
		e.prune(w)
	case strings.HasPrefix(path, "/images/") && path != "/images/json":
		rest := strings.TrimPrefix(path, "/images/")
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(rest, "/json"):
			i, ok := e.image(strings.TrimSuffix(rest, "/json"))
			if !ok {
				fail(w, http.StatusNotFound, "No such image: "+strings.TrimSuffix(rest, "/json"))
				return true
			}
			digests := []string{}
			if i.Digest != "" && len(i.Tags) > 0 {
				repo, _, _ := strings.Cut(i.Tags[0], ":")
				digests = append(digests, repo+"@"+i.Digest)
			}
			answer(w, map[string]any{"Id": i.ID, "RepoTags": i.Tags, "RepoDigests": digests, "Size": i.Size})
		case r.Method == http.MethodPost && strings.HasSuffix(rest, "/tag"):
			e.tag(w, strings.TrimSuffix(rest, "/tag"), q.Get("repo")+":"+q.Get("tag"))
		case r.Method == http.MethodDelete:
			e.removeImage(w, rest, q.Get("force") == "true")
		default:
			return false
		}
	case strings.HasPrefix(path, "/containers/"):
		ref, what, _ := strings.Cut(strings.TrimPrefix(path, "/containers/"), "/")
		if !(what == "" && r.Method == http.MethodDelete) && !slices.Contains([]string{"pause", "unpause", "kill", "top", "update", "rename"}, what) {
			return false
		}
		c, ok := e.container(ref)
		if !ok {
			fail(w, http.StatusNotFound, "No such container: "+ref)
			return true
		}
		e.containerWrite(w, r, c, what)
	default:
		return false
	}
	return true
}

func (e *Engine) put(c Container) {
	e.mu.Lock()
	if i := slices.IndexFunc(e.st.Containers, func(x Container) bool { return x.ID == c.ID }); i >= 0 {
		e.st.Containers[i] = c
	}
	e.mu.Unlock()
}

func (e *Engine) containerWrite(w http.ResponseWriter, r *http.Request, c Container, what string) {
	q := r.URL.Query()
	conflict := func() { fail(w, http.StatusConflict, fmt.Sprintf("Container %s is %s", c.ID, c.Status)) }
	switch what {
	case "pause", "unpause":
		if what == "pause" && c.Status != "running" || what == "unpause" && c.Status != "paused" {
			conflict()
			return
		}
		c.Status = map[string]string{"pause": "paused", "unpause": "running"}[what]
	case "kill":
		if c.Status != "running" && c.Status != "paused" && c.Status != "restarting" {
			conflict()
			return
		}
		c.Status, c.ExitCode = "exited", 137
		if q.Get("signal") == "TERM" {
			c.ExitCode = 143
		}
	case "top":
		if c.Status != "running" {
			conflict()
			return
		}
		answer(w, map[string]any{"Titles": []string{"UID", "PID", "CMD"}, "Processes": [][]string{{"root", "4242", c.Image}}})
		return
	case "update":
		var body struct{ RestartPolicy struct{ Name string } }
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		c.RestartPolicy = body.RestartPolicy.Name
		e.put(c)
		answer(w, map[string]any{"Warnings": []string{}})
		return
	case "rename":
		if e.FailRename != "" {
			msg := e.FailRename
			e.FailRename = ""
			fail(w, http.StatusInternalServerError, msg)
			return
		}
		name := q.Get("name")
		if other, ok := e.container(name); ok && other.ID != c.ID {
			fail(w, http.StatusConflict, "Conflict. The container name \"/"+name+"\" is already in use")
			return
		}
		c.Name = name
	case "":
		if c.Status == "running" && q.Get("force") != "true" {
			fail(w, http.StatusConflict, "You cannot remove a running container "+c.ID+". Stop the container before attempting removal or force remove")
			return
		}
		e.Remove(c.ID)
		if q.Get("v") == "true" {
			e.mu.Lock()
			for _, m := range c.Mounts {
				if m.Anonymous {
					e.st.Volumes = slices.DeleteFunc(e.st.Volumes, func(v Volume) bool { return v.Name == m.Name })
				}
			}
			e.mu.Unlock()
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	e.put(c)
	e.Emit("container", what, c.ID, c.Name)
	w.WriteHeader(http.StatusNoContent)
}

// image finds an image by tag (latest when untagged) or ID.
func (e *Engine) image(ref string) (Image, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	i := e.imageIndex(ref)
	if i < 0 {
		return Image{}, false
	}
	return e.st.Images[i], true
}

func withTag(ref string) string {
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") || strings.HasPrefix(ref, "sha256:") {
		return ref
	}
	return ref + ":latest"
}

func (e *Engine) imageIndex(ref string) int {
	return slices.IndexFunc(e.st.Images, func(i Image) bool { return i.ID == ref || slices.Contains(i.Tags, withTag(ref)) })
}

func (e *Engine) create(w http.ResponseWriter, r *http.Request, name string) {
	var body struct {
		Image      string
		Env, Cmd   []string
		User       string
		Labels     map[string]string
		HostConfig struct {
			RestartPolicy struct{ Name string }
			PortBindings  map[string][]struct{ HostIp, HostPort string }
			Mounts        []struct {
				Type, Source, Target string
				ReadOnly             bool
			}
		}
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	img, ok := e.image(body.Image)
	if !ok {
		fail(w, http.StatusNotFound, "No such image: "+body.Image)
		return
	}
	if _, ok := e.container(name); ok {
		fail(w, http.StatusConflict, "Conflict. The container name \"/"+name+"\" is already in use")
		return
	}
	e.mu.Lock()
	seq := len(e.requests)
	failing := slices.Contains(e.st.FailImages, body.Image)
	e.mu.Unlock()
	c := Container{ID: ID(fmt.Sprintf("%s#%d", name, seq)), Name: name, Image: body.Image, ImageID: img.ID, Status: "created",
		User: body.User, RestartPolicy: body.HostConfig.RestartPolicy.Name, Labels: body.Labels, Env: body.Env, Cmd: body.Cmd}
	if failing {
		c.FailStart = "exec format error"
	}
	for key, bs := range body.HostConfig.PortBindings {
		port, proto, _ := strings.Cut(key, "/")
		cp, _ := strconv.Atoi(port)
		for _, b := range bs {
			hp, _ := strconv.Atoi(b.HostPort)
			c.Ports = append(c.Ports, Port{ContainerPort: cp, Proto: proto, HostIP: b.HostIp, HostPort: hp})
		}
	}
	for _, m := range body.HostConfig.Mounts {
		mt := Mount{Type: m.Type, Source: m.Source, Destination: m.Target, RW: !m.ReadOnly}
		if m.Type == "volume" {
			mt.Name, mt.Source = m.Source, "/var/lib/docker/volumes/"+m.Source+"/_data"
			e.mu.Lock()
			if !slices.ContainsFunc(e.st.Volumes, func(v Volume) bool { return v.Name == m.Source }) {
				e.st.Volumes = append(e.st.Volumes, Volume{Name: m.Source, Driver: "local", Mountpoint: mt.Source})
			}
			e.mu.Unlock()
		}
		c.Mounts = append(c.Mounts, mt)
	}
	e.mu.Lock()
	e.st.Containers = append(e.st.Containers, c)
	e.mu.Unlock()
	e.Emit("container", "create", c.ID, c.Name)
	w.WriteHeader(http.StatusCreated)
	answer(w, map[string]any{"Id": c.ID, "Warnings": []string{}})
}

// pull streams a pull's progress: the image comes from Registry (by its
// tag); a registry with a credential refuses a pull without the right
// X-Registry-Auth inside the stream, as the engine does.
func (e *Engine) pull(w http.ResponseWriter, r *http.Request, from, tag string) {
	ref := from + ":" + tag
	if strings.HasPrefix(tag, "sha256:") {
		ref = from + "@" + tag
	}
	e.mu.Lock()
	want := e.st.RegistryAuth
	i := slices.IndexFunc(e.st.Registry, func(i Image) bool { return slices.Contains(i.Tags, ref) })
	var img Image
	if i >= 0 {
		img = e.st.Registry[i]
	}
	e.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	enc := json.NewEncoder(w)
	got := ""
	if h := r.Header.Get("X-Registry-Auth"); h != "" {
		raw, _ := base64.URLEncoding.DecodeString(h)
		var a struct{ Username, Password string }
		_ = json.Unmarshal(raw, &a)
		got = a.Username + ":" + a.Password
	}
	_ = enc.Encode(map[string]string{"status": "Pulling from " + from, "id": tag})
	switch {
	case want != "" && got != want:
		_ = enc.Encode(map[string]any{"error": "unauthorized: authentication required", "errorDetail": map[string]string{"message": "unauthorized"}})
		return
	case i < 0:
		_ = enc.Encode(map[string]any{"error": "manifest for " + ref + " not found: manifest unknown"})
		return
	}
	_ = enc.Encode(map[string]string{"status": "Downloading", "id": img.ID[7:19], "progress": "[==>  ] 1MB/2MB"})
	_ = enc.Encode(map[string]string{"status": "Download complete", "id": img.ID[7:19]})
	e.mu.Lock()
	if k := e.imageIndex(img.ID); k >= 0 {
		e.st.Images[k].Tags = append(slices.DeleteFunc(e.st.Images[k].Tags, func(t string) bool { return t == ref }), ref)
	} else {
		e.st.Images = append(e.st.Images, Image{ID: img.ID, Tags: []string{ref}, Size: img.Size, Created: img.Created})
	}
	e.mu.Unlock()
	_ = enc.Encode(map[string]string{"status": "Status: Downloaded newer image for " + ref})
}

func (e *Engine) tag(w http.ResponseWriter, src, dst string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	i := e.imageIndex(src)
	if i < 0 {
		fail(w, http.StatusNotFound, "No such image: "+src)
		return
	}
	for k := range e.st.Images {
		e.st.Images[k].Tags = slices.DeleteFunc(e.st.Images[k].Tags, func(t string) bool { return t == dst })
	}
	e.st.Images[i].Tags = append(e.st.Images[i].Tags, dst)
	w.WriteHeader(http.StatusCreated)
}

func (e *Engine) removeImage(w http.ResponseWriter, ref string, force bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	i := e.imageIndex(ref)
	if i < 0 {
		fail(w, http.StatusNotFound, "No such image: "+ref)
		return
	}
	img := e.st.Images[i]
	if !strings.HasPrefix(ref, "sha256:") && len(img.Tags) > 1 {
		e.st.Images[i].Tags = slices.DeleteFunc(slices.Clone(img.Tags), func(t string) bool { return t == withTag(ref) })
		answer(w, []map[string]string{{"Untagged": withTag(ref)}})
		return
	}
	if !force && slices.ContainsFunc(e.st.Containers, func(c Container) bool { return c.ImageID == img.ID }) {
		fail(w, http.StatusConflict, "conflict: unable to remove repository reference \""+ref+"\" (must force) - container is using its referenced image")
		return
	}
	e.st.Images = slices.Delete(e.st.Images, i, i+1)
	answer(w, []map[string]string{{"Deleted": img.ID}})
}

// prune removes the dangling images (no tag) no container uses.
func (e *Engine) prune(w http.ResponseWriter) {
	e.mu.Lock()
	defer e.mu.Unlock()
	var deleted []map[string]string
	var space int64
	e.st.Images = slices.DeleteFunc(e.st.Images, func(i Image) bool {
		used := slices.ContainsFunc(e.st.Containers, func(c Container) bool { return c.ImageID == i.ID })
		if len(i.Tags) == 0 && !used {
			deleted = append(deleted, map[string]string{"Deleted": i.ID})
			space += i.Size
			return true
		}
		return false
	})
	answer(w, map[string]any{"ImagesDeleted": deleted, "SpaceReclaimed": space})
}

func (e *Engine) df(w http.ResponseWriter) {
	e.mu.Lock()
	defer e.mu.Unlock()
	var layers int64
	images := []map[string]any{}
	for _, i := range e.st.Images {
		n := 0
		for _, c := range e.st.Containers {
			if c.ImageID == i.ID {
				n++
			}
		}
		layers += i.Size
		images = append(images, map[string]any{"Id": i.ID, "Containers": n, "Size": i.Size})
	}
	ctrs := []map[string]any{}
	for _, c := range e.st.Containers {
		ctrs = append(ctrs, map[string]any{"Id": c.ID, "State": c.Status, "SizeRw": 4096})
	}
	vols := []map[string]any{}
	for _, v := range e.st.Volumes {
		refs := 0
		for _, c := range e.st.Containers {
			if slices.ContainsFunc(c.Mounts, func(m Mount) bool { return m.Name == v.Name }) {
				refs++
			}
		}
		vols = append(vols, map[string]any{"Name": v.Name, "UsageData": map[string]int64{"Size": 1 << 20, "RefCount": int64(refs)}})
	}
	answer(w, map[string]any{"LayersSize": layers, "Images": images, "Containers": ctrs, "Volumes": vols, "BuildCache": []any{}})
}
