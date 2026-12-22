package docker

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// The extensions the backend implements (the operation contract declares
// them: internal/api Extensions, runtime docker).
const (
	extPause       = "pause"
	extUnpause     = "unpause"
	extKill        = "kill"
	extTop         = "top"
	extLogsExport  = "logs.export"
	extLogsClear   = "logs.clear"
	extRemove      = "remove"
	extPurge       = "purge"
	extRecreate    = "recreate"
	extCreate      = "create"
	extDF          = "df"
	extImagePull   = "image.pull"
	extImageTag    = "image.tag"
	extImageRemove = "image.remove"
	extImagePrune  = "image.prune"
	extExec        = "exec"
)

// ObjectExtensions are the object-scope extensions Describe reports.
var ObjectExtensions = []string{extPause, extUnpause, extKill, extTop, extLogsExport, extLogsClear, extRemove, extPurge, extRecreate, extCreate,
	extNetworkConnect, extNetworkDisconnect, extExec, extBackup, extRestore, extBackups, extImageCheck}

// ExportLimit bounds a log export (bytes of text).
const ExportLimit = 8 << 20

// Name suffixes of a recreate in progress: the new container until it
// takes the name, the old one until it is removed.
const (
	newSuffix = "-airctl-new"
	oldSuffix = "-airctl-old"
)

// LabelService is the label a container a managed service's install
// created carries (the service's name): only such a container is removed
// when the install is taken back.
const LabelService = "airctl.service"

// Signals are the signals kill sends (the contract lists the same,
// api.ExtKillSignals; a world test holds them equal).
var Signals = []string{"KILL", "TERM", "INT", "HUP", "QUIT", "USR1", "USR2"}

// describeExt is what each object-scope extension needs of the
// container's state now.
func describeExt(o spi.Observation) map[string]spi.Support {
	yes := spi.Support{OK: true}
	no := func(key string, kv ...string) spi.Support { return spi.Support{Reason: spi.Key(key, kv...)} }
	out := map[string]spi.Support{}
	n := o.Native.Docker
	if !o.Present || n == nil {
		for _, e := range ObjectExtensions {
			out[e] = no(NoObject)
		}
		out[extCreate] = yes
		if o.Replaced != "" {
			out[extCreate] = no("err.detail.docker.name_taken")
		}
		return out
	}
	when := func(s spi.Support, ok bool) spi.Support {
		if ok {
			return yes
		}
		return s
	}
	st := n.Status
	blocked := no(notStatus, "status", st)
	out[extPause] = when(blocked, st == "running")
	out[extUnpause] = when(blocked, st == "paused")
	out[extKill] = when(blocked, slices.Contains([]string{"running", "paused", "restarting"}, st))
	out[extTop] = when(no("err.detail.docker.container_not_running"), st == "running")
	out[extLogsExport] = yes
	out[extLogsClear] = when(no("err.detail.docker.logs_not_json_file", "driver", n.LogDriver), n.LogDriver == "json-file")
	out[extRemove] = when(blocked, st != "removing")
	out[extPurge] = out[extRemove]
	out[extRecreate] = when(blocked, st != "removing" && st != "dead")
	out[extCreate] = no("err.detail.docker.container_exists")
	out[extNetworkConnect] = when(blocked, st != "removing" && st != "dead")
	out[extNetworkDisconnect] = out[extNetworkConnect]
	out[extExec] = when(no("err.detail.docker.container_not_running"), st == "running")
	out[extBackup] = when(blocked, st != "removing" && st != "dead")
	out[extRestore] = out[extBackup]
	out[extBackups] = yes
	out[extImageCheck] = yes
	return out
}

// object is the container of an object-scope extension.
func object(r *spi.Ref, name string) (spi.DockerRef, error) {
	if r == nil {
		return spi.DockerRef{}, fault.User(fault.Invalid, "err.detail.docker.extension_acts_on_a_container", map[string]string{"extension": fmt.Sprint(name)}, "docker extension %s acts on a container", name)
	}
	if name == extCreate {
		if r.Kind != spi.RuntimeDocker || r.Docker == nil || validate.ContainerName(r.Docker.Name) != nil {
			return spi.DockerRef{}, fault.User(fault.Invalid, "err.detail.docker.not_a_docker_container_reference", nil, "not a docker container reference")
		}
		return *r.Docker, nil
	}
	return containerOf(*r)
}

func decode(params []byte, v any) error {
	if len(params) == 0 {
		params = []byte("{}")
	}
	d := json.NewDecoder(bytes.NewReader(params))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return fault.User(fault.Invalid, "err.detail.docker.extension_params", nil, "extension params: %v", err)
	}
	return nil
}

// ExtRead answers top, logs.export and df.
func (b *Backend) ExtRead(ctx context.Context, r *spi.Ref, name string, params []byte) ([]byte, error) {
	switch name {
	case extComposeShow, extComposeFiles:
		p, err := composeRef(r)
		if err != nil {
			return nil, err
		}
		var q struct {
			Name string `json:"name"`
		}
		if err := decode(params, &q); err != nil {
			return nil, err
		}
		return b.composeRead(ctx, p, name)
	case extTop:
		c, err := object(r, name)
		if err != nil {
			return nil, err
		}
		var top struct {
			Titles    []string
			Processes [][]string
		}
		if err := b.api().get(ctx, idPath(c.ID, "/top"), 4<<20, &top); err != nil {
			return nil, err
		}
		if top.Titles == nil {
			top.Titles = []string{}
		}
		if top.Processes == nil {
			top.Processes = [][]string{}
		}
		return json.Marshal(map[string]any{"titles": top.Titles, "processes": top.Processes})
	case extLogsExport:
		if _, err := object(r, name); err != nil {
			return nil, err
		}
		ch, err := b.Logs(ctx, *r, spi.LogQuery{Since: 1, MaxLines: 1 << 20, MaxBytes: ExportLimit})
		if err != nil {
			return nil, err
		}
		var sb strings.Builder
		for _, l := range ch.Lines {
			sb.WriteString(time.Unix(l.At, 0).UTC().Format(time.RFC3339))
			sb.WriteByte(' ')
			sb.WriteString(printable(l.Text))
			sb.WriteByte('\n')
		}
		return json.Marshal(map[string]any{"text": sb.String(), "cut": ch.Cut})
	case extDF:
		return b.df(ctx)
	case extBackups:
		return b.backups(r, params)
	case extImageCheck:
		return b.imageCheck(ctx, r)
	case extEngineShow, extEnginePreview:
		return b.engineRead(name, params)
	}
	return nil, unknown(name)
}

func unknown(name string) error {
	return fault.User(fault.Unsupported, "err.detail.docker.docker_extension_read_write", map[string]string{"write": fmt.Sprint(name)}, "docker has no extension read or write %q", name)
}

// printable drops control characters but the tab.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\t' || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

// df sums GET /system/df by kind.
func (b *Backend) df(ctx context.Context) ([]byte, error) {
	var a struct {
		LayersSize int64
		Images     []struct {
			Containers int
			Size       int64
		}
		Containers []struct {
			State  string
			SizeRw int64
		}
		Volumes []struct {
			UsageData struct{ Size, RefCount int64 }
		}
		BuildCache []struct {
			InUse bool
			Size  int64
		}
	}
	if err := b.api().get(ctx, "/system/df", 16<<20, &a); err != nil {
		return nil, err
	}
	type use struct {
		Count       int   `json:"count"`
		Active      int   `json:"active"`
		Size        int64 `json:"size"`
		Reclaimable int64 `json:"reclaimable"`
	}
	var img, ctr, vol, bc use
	img.Count, img.Size = len(a.Images), a.LayersSize
	for _, i := range a.Images {
		if i.Containers > 0 {
			img.Active++
		} else {
			img.Reclaimable += i.Size
		}
	}
	ctr.Count = len(a.Containers)
	for _, c := range a.Containers {
		ctr.Size += c.SizeRw
		if c.State == "running" {
			ctr.Active++
		} else {
			ctr.Reclaimable += c.SizeRw
		}
	}
	vol.Count = len(a.Volumes)
	for _, v := range a.Volumes {
		size := max(v.UsageData.Size, 0)
		vol.Size += size
		if v.UsageData.RefCount > 0 {
			vol.Active++
		} else {
			vol.Reclaimable += size
		}
	}
	bc.Count = len(a.BuildCache)
	for _, c := range a.BuildCache {
		bc.Size += c.Size
		if c.InUse {
			bc.Active++
		} else {
			bc.Reclaimable += c.Size
		}
	}
	return json.Marshal(map[string]use{"images": img, "containers": ctr, "volumes": vol, "build_cache": bc})
}

// recreateUndo is what a recreate's undo restores: the old container
// under its name, started again when it ran.
type recreateUndo struct {
	Name    string `json:"name"`
	Old     string `json:"old"`
	Running bool   `json:"running"`
}

// createUndo is what a create's undo removes: the container under the
// name, only when it carries the service's label.
type createUndo struct {
	Name    string `json:"name"`
	Service string `json:"service"`
}

type tagParams struct {
	Image string `json:"image"`
	Tag   string `json:"tag"`
}

// ExtUndoOf: pause and unpause undo each other; a tag is undone by
// removing it (a tag that exists already is refused: its undo would
// remove what was there); a recreate restores the old container; a
// create removes what it created. kill, logs.clear, remove and the
// image removals have no undo (final).
func (b *Backend) ExtUndoOf(ctx context.Context, r *spi.Ref, name string, params []byte) ([]byte, error) {
	switch name {
	case extComposeWrite:
		p, err := composeRef(r)
		if err != nil {
			return nil, err
		}
		return b.composeUndoOf(ctx, p, params)
	case extComposeRebuild, extComposePull, extComposeUp, extComposeDown:
		if _, err := composeRef(r); err != nil {
			return nil, err
		}
		return []byte("{}"), nil
	case extPause, extUnpause:
		if _, err := object(r, name); err != nil {
			return nil, err
		}
		return []byte("{}"), nil
	case extBackup:
		return b.backupUndoOf(r, params)
	case extRestore:
		p, err := b.decodeBackup(params)
		if err != nil {
			return nil, err
		}
		if p.Create != nil {
			if err := checkImages(p.Create.Image); err != nil {
				return nil, err
			}
			_, head, done, err := b.openArchive(p.Name, p.Archive)
			if err != nil {
				return nil, err
			}
			done()
			if p.Create.Image != head.Image {
				return nil, fault.User(fault.Conflict, "err.detail.docker.archive_made_image_create_uses", map[string]string{"archive": fmt.Sprint(p.Archive), "image": fmt.Sprint(head.Image), "uses": fmt.Sprint(p.Create.Image)}, "archive %s was made from image %s; create uses %s", p.Archive, head.Image, p.Create.Image)
			}
			return nil, nil
		}
		if _, _, _, _, err := b.restoreArchiveTarget(ctx, r, params); err != nil {
			return nil, err
		}
		return nil, nil
	case extRecreate:
		c, err := object(r, name)
		if err != nil {
			return nil, err
		}
		a, err := b.inspect(ctx, c.ID)
		if err != nil {
			return nil, err
		}
		return json.Marshal(recreateUndo{Name: c.Name, Old: c.ID, Running: running(a.State.Status)})
	case extCreate:
		var p createParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		return json.Marshal(createUndo{Name: p.Container, Service: p.Labels[LabelService]})
	case extImageTag:
		var p tagParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		if err := b.api().get(ctx, imagePath(p.Tag, "/json"), 4<<20, &struct{}{}); err == nil {
			return nil, fault.User(fault.Conflict, "err.detail.docker.image_exists_already", map[string]string{"image": fmt.Sprint(p.Tag)}, "image %s exists already", p.Tag)
		} else if !errors.Is(err, fault.NotFound) {
			return nil, err
		}
		return json.Marshal(p)
	case extNetworkCreate, extVolumeCreate, extNetworkConnect, extNetworkDisconnect:
		return b.objUndoOf(ctx, r, name, params)
	case extEngineSet:
		return b.engineUndoOf(params)
	}
	return nil, nil
}

func running(status string) bool {
	return status == "running" || status == "restarting" || status == "paused"
}

func imagePath(ref, rest string) string { return "/images/" + ref + rest }

// ExtAct performs a write.
func (b *Backend) ExtAct(ctx context.Context, r *spi.Ref, name string, params []byte) (*spi.Ref, error) {
	switch name {
	case extBackup:
		return nil, b.backup(ctx, r, params)
	case extRestore:
		return b.restoreArchive(ctx, r, params)
	case extComposeWrite, extComposeRebuild, extComposePull, extComposeUp, extComposeDown:
		p, err := composeRef(r)
		if err != nil {
			return nil, err
		}
		switch name {
		case extComposeWrite:
			return nil, b.composeAct(ctx, p, params)
		case extComposeRebuild:
			return nil, b.composeRebuild(ctx, p)
		case extComposePull:
			return nil, b.composePull(ctx, p)
		case extComposeUp:
			return nil, b.composeUp(ctx, p)
		default:
			return nil, b.composeDown(ctx, p)
		}
	case extPause, extUnpause, extKill, extLogsClear, extRemove, extPurge, extRecreate, extCreate:
		c, err := object(r, name)
		if err != nil {
			return nil, err
		}
		return b.actObject(ctx, c, name, params)
	case extImageTag:
		var p tagParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		if err := checkImages(p.Image, p.Tag); err != nil {
			return nil, err
		}
		repo, tag := splitTag(p.Tag)
		return nil, b.api().call(ctx, http.MethodPost, imagePath(p.Image, "/tag?"+url.Values{"repo": {repo}, "tag": {tag}}.Encode()), nil, nil, ActTimeout, 64<<10, nil)
	case extImageRemove:
		var p struct {
			Image string `json:"image"`
			Force bool   `json:"force"`
		}
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		if err := checkImages(p.Image); err != nil {
			return nil, err
		}
		return nil, b.api().call(ctx, http.MethodDelete, imagePath(p.Image, "?force="+strconv.FormatBool(p.Force)), nil, nil, ActTimeout, 1<<20, nil)
	case extImagePrune:
		if err := decode(params, &struct{}{}); err != nil {
			return nil, err
		}
		f := url.Values{"filters": {`{"dangling":["true"]}`}}
		return nil, b.api().call(ctx, http.MethodPost, "/images/prune?"+f.Encode(), nil, nil, ActTimeout, 4<<20, nil)
	case extNetworkCreate, extNetworkRemove, extVolumeCreate, extVolumeRemove, extNetworkConnect, extNetworkDisconnect:
		return nil, b.objAct(ctx, r, name, params)
	case extEngineSet:
		return nil, b.engineSet(ctx, params)
	}
	return nil, unknown(name)
}

func checkImages(refs ...string) error {
	for _, ref := range refs {
		if err := validate.ImageRef(ref); err != nil {
			return err
		}
	}
	return nil
}

// splitTag splits repository:tag (latest when there is no tag).
func splitTag(ref string) (string, string) {
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		return ref[:i], ref[i+1:]
	}
	return ref, "latest"
}

func (b *Backend) actObject(ctx context.Context, c spi.DockerRef, name string, params []byte) (*spi.Ref, error) {
	e := b.api()
	switch name {
	case extPause, extUnpause:
		if err := decode(params, &struct {
			Name string `json:"name"`
		}{}); err != nil {
			return nil, err
		}
		return nil, e.post(ctx, idPath(c.ID, "/"+name))
	case extKill:
		var p struct {
			Name   string `json:"name"`
			Signal string `json:"signal"`
		}
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		if p.Signal == "" {
			p.Signal = "KILL"
		}
		if !slices.Contains(Signals, p.Signal) {
			return nil, fault.User(fault.Invalid, "err.detail.docker.signal_is_not_one_of", map[string]string{"signal": fmt.Sprint(p.Signal), "value": fmt.Sprint(strings.Join(Signals, ", "))}, "signal %q is not one of %s", p.Signal, strings.Join(Signals, ", "))
		}
		return nil, e.post(ctx, idPath(c.ID, "/kill?signal="+p.Signal))
	case extLogsClear:
		return nil, b.clearLog(ctx, c.ID)
	case extRemove, extPurge:
		var p struct {
			Name  string `json:"name"`
			Force bool   `json:"force"`
		}
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		v := url.Values{"force": {strconv.FormatBool(p.Force)}, "v": {strconv.FormatBool(name == extPurge)}}
		if err := e.call(ctx, http.MethodDelete, idPath(c.ID, "?"+v.Encode()), nil, nil, ActTimeout, 64<<10, nil); err != nil {
			return nil, err
		}
		return &spi.Ref{Kind: spi.RuntimeDocker, Docker: &spi.DockerRef{Name: c.Name}}, nil
	case extRecreate:
		var p struct {
			Name  string `json:"name"`
			Image string `json:"image"`
		}
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		return b.recreate(ctx, c, p.Image)
	case extCreate:
		var p createParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		if p.Container != c.Name {
			return nil, fault.User(fault.Invalid, "err.detail.docker.create_names_container_service_container", map[string]string{"container": fmt.Sprint(p.Container), "service": fmt.Sprint(c.Name)}, "create names container %s, the service is container %s", p.Container, c.Name)
		}
		return b.create(ctx, p)
	}
	return nil, unknown(name)
}

// clearLog truncates the container's json-file log: only the file the
// engine reports, at its own place under the engine's root
// (<DockerRootDir>/containers/<id>/<id>-json.log).
func (b *Backend) clearLog(ctx context.Context, id string) error {
	var a struct {
		LogPath    string
		HostConfig struct{ LogConfig struct{ Type string } }
	}
	if err := b.api().get(ctx, idPath(id, "/json"), 4<<20, &a); err != nil {
		return err
	}
	if a.HostConfig.LogConfig.Type != "json-file" {
		return fault.User(fault.Unsupported, "err.detail.docker.container_logs_json_file_aircreach_clear", map[string]string{"value": fmt.Sprint(a.HostConfig.LogConfig.Type)}, "the container logs to %s, not a json-file AirCreach can clear", a.HostConfig.LogConfig.Type)
	}
	var info struct{ DockerRootDir string }
	if err := b.api().get(ctx, "/info", 1<<20, &info); err != nil {
		return err
	}
	want := filepath.Join(info.DockerRootDir, "containers", id, id+"-json.log")
	if info.DockerRootDir == "" || !filepath.IsAbs(want) || a.LogPath != want {
		return fault.User(fault.SafetyCheck, "err.detail.docker.container_s_log", map[string]string{"path": fmt.Sprint(a.LogPath), "want": want}, "the container's log is at %q, not at %q", a.LogPath, want)
	}
	if err := os.Truncate(want, 0); err != nil {
		return fault.User(fault.ServiceFailed, "err.detail.docker.clearing_the_container_s_log", nil, "clearing the container's log: %v", err)
	}
	return nil
}

// ExtUndo takes a pause, unpause, tag, recreate or create back.
func (b *Backend) ExtUndo(ctx context.Context, r *spi.Ref, name string, undo []byte) error {
	e := b.api()
	switch name {
	case extBackup:
		return b.backupUndo(undo)
	case extComposeWrite:
		if _, err := composeRef(r); err != nil {
			return err
		}
		return b.composeUndoWrite(undo)
	case extPause, extUnpause:
		c, err := object(r, name)
		if err != nil {
			return err
		}
		back := map[string]string{extPause: extUnpause, extUnpause: extPause}[name]
		err = e.post(ctx, idPath(c.ID, "/"+back))
		if errors.Is(err, fault.NotFound) {
			return nil
		}
		return err
	case extImageTag:
		var p tagParams
		if err := decode(undo, &p); err != nil {
			return err
		}
		err := e.call(ctx, http.MethodDelete, imagePath(p.Tag, "?noprune=true"), nil, nil, ActTimeout, 1<<20, nil)
		if errors.Is(err, fault.NotFound) {
			return nil
		}
		return err
	case extRecreate:
		var u recreateUndo
		if err := jsonstrict.Decode(undo, &u); err != nil {
			return err
		}
		return b.restore(ctx, u)
	case extCreate:
		var u createUndo
		if err := jsonstrict.Decode(undo, &u); err != nil {
			return err
		}
		a, err := b.inspect(ctx, u.Name)
		if errors.Is(err, fault.NotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if a.Config.Labels[LabelService] != u.Service || u.Service == "" {
			return fault.User(fault.SafetyCheck, "err.detail.docker.container_one_aircreach_created_service_stays", map[string]string{"container": fmt.Sprint(u.Name), "service": fmt.Sprint(u.Service)}, "container %s is not the one AirCreach created for service %s; it stays", u.Name, u.Service)
		}
		return e.call(ctx, http.MethodDelete, idPath(a.ID, "?force=true&v=true"), nil, nil, ActTimeout, 64<<10, nil)
	case extNetworkCreate, extVolumeCreate, extNetworkConnect, extNetworkDisconnect:
		return b.objUndo(ctx, r, name, undo)
	case extEngineSet:
		return b.engineUndo(ctx, undo)
	}
	return unknown(name)
}

// ExtDone tells whether a final write took effect: a killed container
// no longer runs, a removed container or image is gone, a recreated
// container's old one is gone and its name has another, a cleared log
// is empty. A prune is never known to have happened.
func (b *Backend) ExtDone(ctx context.Context, r *spi.Ref, name string, params []byte) (bool, error) {
	gone := func(path string) (bool, error) {
		err := b.api().get(ctx, path, 4<<20, &struct{}{})
		if errors.Is(err, fault.NotFound) {
			return true, nil
		}
		return false, err
	}
	switch name {
	case extBackup:
		return b.backupDone(params)
	case extRestore:
		// what a restore put back cannot be told from what was there: a
		// crash leaves it not done (running it again is harmless)
		return false, nil
	case extComposeWrite:
		return b.composeDone(params)
	case extComposeRebuild:
		p, err := composeRef(r)
		if err != nil {
			return false, err
		}
		return b.rebuilt(ctx, p)
	case extComposePull, extComposeUp, extComposeDown:
		return false, nil
	case extKill, extLogsClear, extRemove, extPurge, extRecreate:
		c, err := object(r, name)
		if err != nil {
			return false, err
		}
		a, err := b.inspect(ctx, c.ID)
		switch {
		case errors.Is(err, fault.NotFound):
			if name != extRecreate {
				return true, nil
			}
			now, err := b.inspect(ctx, c.Name)
			return err == nil && now.ID != c.ID, nil
		case err != nil:
			return false, err
		case name == extKill:
			return !running(a.State.Status), nil
		case name == extLogsClear:
			var p struct{ LogPath string }
			if err := b.api().get(ctx, idPath(c.ID, "/json"), 4<<20, &p); err != nil {
				return false, err
			}
			st, err := os.Stat(p.LogPath)
			return err == nil && st.Size() == 0, nil
		}
		return false, nil
	case extImageRemove:
		var p struct {
			Image string `json:"image"`
			Force bool   `json:"force"`
		}
		if err := decode(params, &p); err != nil {
			return false, err
		}
		return gone(imagePath(p.Image, "/json"))
	case extNetworkRemove, extVolumeRemove:
		return b.objDone(ctx, name, params)
	}
	return false, nil
}

// ExtLong runs an image pull: POST /images/create, with the registry
// credential ("user:password") in X-Registry-Auth for this request
// only; each progress message is a line.
func (b *Backend) ExtLong(ctx context.Context, name string, params, secret []byte, progress func(string)) error {
	if name != extImagePull {
		return unknown(name)
	}
	var p struct {
		Image string `json:"image"`
		Auth  string `json:"auth"`
	}
	if err := decode(params, &p); err != nil {
		return err
	}
	if err := checkImages(p.Image); err != nil {
		return err
	}
	from, tag := p.Image, ""
	if i := strings.Index(from, "@"); i >= 0 {
		from, tag = from[:i], from[i+1:]
	} else {
		from, tag = splitTag(from)
	}
	var h http.Header
	if secret != nil {
		user, pass, ok := strings.Cut(string(secret), ":")
		if !ok || user == "" {
			return fault.User(fault.Invalid, "err.detail.docker.registry_credential_user_password", nil, "the registry credential is not user:password")
		}
		js, _ := json.Marshal(map[string]string{"username": user, "password": pass, "serveraddress": registry(p.Image)})
		h = http.Header{"X-Registry-Auth": {base64.URLEncoding.EncodeToString(js)}}
	}
	res, err := b.api().streamWith(ctx, http.MethodPost, "/images/create?"+url.Values{"fromImage": {from}, "tag": {tag}}.Encode(), h)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	d := json.NewDecoder(io.LimitReader(res.Body, 64<<20))
	for {
		var m struct {
			Status   string `json:"status"`
			ID       string `json:"id"`
			Progress string `json:"progress"`
			Error    string `json:"error"`
		}
		if err := d.Decode(&m); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return fault.User(fault.ServiceFailed, "err.detail.docker.docker_engine_reading_pull_s_progress", nil, "docker engine: reading the pull's progress: %v", err)
		}
		if m.Error != "" {
			return fault.User(fault.ServiceFailed, "err.detail.docker.engine_pull", map[string]string{"pull": fmt.Sprint(p.Image), "value": fmt.Sprint(printable(m.Error))}, "docker engine: pull %s: %s", p.Image, printable(m.Error))
		}
		line := strings.TrimSpace(strings.Join(slices.DeleteFunc([]string{m.ID, m.Status, m.Progress}, func(s string) bool { return s == "" }), " "))
		progress(printable(line))
	}
}

// registry is the registry an image reference names (docker.io unless
// its first component is a host: it has a dot or a port, or is
// localhost).
func registry(ref string) string {
	first, _, ok := strings.Cut(ref, "/")
	if ok && (strings.ContainsAny(first, ".:") || first == "localhost") {
		return first
	}
	return "docker.io"
}

// createParams is a managed container's creation (internal/api
// DockerCreate).
type createParams struct {
	Container string            `json:"container"`
	Image     string            `json:"image"`
	Command   []string          `json:"command"`
	Env       []string          `json:"env"`
	User      string            `json:"user"`
	Ports     []portSpec        `json:"ports"`
	Mounts    []mountSpec       `json:"mounts"`
	Restart   string            `json:"restart"`
	Labels    map[string]string `json:"labels"`
	// NoStart skips startChecked (remapped restore writes mounts while stopped).
	NoStart bool `json:"no_start,omitempty"`
}

type portSpec struct {
	Container int    `json:"container"`
	Host      int    `json:"host"`
	Proto     string `json:"proto"`
	HostIP    string `json:"host_ip"`
}

type mountSpec struct {
	Type     string `json:"type"`
	Source   string `json:"source"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"read_only"`
}

// present refuses an image the engine does not have (a pull is its own
// task, never part of a plan).
func (b *Backend) present(ctx context.Context, image string) error {
	err := b.api().get(ctx, imagePath(image, "/json"), 4<<20, &struct{}{})
	if errors.Is(err, fault.NotFound) {
		return fault.User(fault.Invalid, "err.detail.docker.image_host_pull_first_runtime_ext", map[string]string{"image": fmt.Sprint(image)}, "image %s is not on this host; pull it first (runtime.ext.docker.image.pull)", image)
	}
	return err
}

// free refuses a container name in use.
func (b *Backend) free(ctx context.Context, name string) error {
	_, err := b.inspect(ctx, name)
	switch {
	case err == nil:
		return fault.User(fault.Conflict, "err.detail.docker.container_named_exists", map[string]string{"named": fmt.Sprint(name)}, "a container named %s exists", name)
	case errors.Is(err, fault.NotFound):
		return nil
	}
	return err
}

// create creates a managed container. Unless NoStart is set it starts it
// and requires it to run, or removes it again and fails.
func (b *Backend) create(ctx context.Context, p createParams) (*spi.Ref, error) {
	if err := checkImages(p.Image); err != nil {
		return nil, err
	}
	if p.Labels[LabelService] == "" {
		return nil, fault.User(fault.Invalid, "err.detail.docker.managed_container_carries_label", map[string]string{"label": fmt.Sprint(LabelService)}, "a managed container carries the label %s", LabelService)
	}
	if err := b.present(ctx, p.Image); err != nil {
		return nil, err
	}
	if err := b.free(ctx, p.Container); err != nil {
		return nil, err
	}
	exposed, bindings := map[string]any{}, map[string][]map[string]string{}
	for _, x := range p.Ports {
		key := strconv.Itoa(x.Container) + "/" + x.Proto
		exposed[key] = struct{}{}
		bindings[key] = append(bindings[key], map[string]string{"HostIp": x.HostIP, "HostPort": strconv.Itoa(x.Host)})
	}
	for k := range p.Labels {
		if strings.HasPrefix(k, "com.docker.compose.") {
			return nil, fault.User(fault.SafetyCheck, "err.detail.docker.label_is_reserved_for_compose", map[string]string{"label": fmt.Sprint(k)}, "label %s is reserved for compose", k)
		}
	}
	mounts := []map[string]any{}
	for _, m := range p.Mounts {
		if m.Type == "bind" {
			if !filepath.IsAbs(m.Source) || filepath.Clean(m.Source) != m.Source {
				return nil, fault.User(fault.Invalid, "err.detail.docker.bind_s_source_clean_absolute_path", nil, "a bind's source is a clean absolute path")
			}
			if isForbiddenHostPath(m.Source) {
				return nil, fault.User(fault.SafetyCheck, "err.detail.docker.bind_source_forbidden_host_safety_floor", map[string]string{"source": fmt.Sprint(m.Source)}, "bind source %s is forbidden by the host safety floor", m.Source)
			}
		}
		mounts = append(mounts, map[string]any{"Type": m.Type, "Source": m.Source, "Target": m.Target, "ReadOnly": m.ReadOnly})
	}
	restart := p.Restart
	if restart == "" {
		restart = "no"
	}
	body := map[string]any{"Image": p.Image, "Env": p.Env, "User": p.User, "Labels": p.Labels, "ExposedPorts": exposed,
		"HostConfig": map[string]any{"RestartPolicy": map[string]string{"Name": restart}, "PortBindings": bindings, "Mounts": mounts}}
	if len(p.Command) > 0 {
		body["Cmd"] = p.Command
	}
	var made struct {
		ID string `json:"Id"`
	}
	if err := b.api().call(ctx, http.MethodPost, "/containers/create?name="+url.QueryEscape(p.Container), nil, body, ActTimeout, 1<<20, &made); err != nil {
		return nil, err
	}
	if !p.NoStart {
		if err := b.startChecked(ctx, made.ID); err != nil {
			_ = b.api().call(ctx, http.MethodDelete, idPath(made.ID, "?force=true&v=true"), nil, nil, ActTimeout, 64<<10, nil)
			return nil, err
		}
	}
	return &spi.Ref{Kind: spi.RuntimeDocker, Docker: &spi.DockerRef{Name: p.Container, ID: made.ID}}, nil
}

// startChecked starts a container and fails unless it runs then.
func (b *Backend) startChecked(ctx context.Context, id string) error {
	if err := b.api().post(ctx, idPath(id, "/start")); err != nil {
		return err
	}
	a, err := b.inspect(ctx, id)
	if err != nil {
		return err
	}
	if a.State.Status != "running" {
		return fault.User(fault.ServiceFailed, "err.detail.docker.container_start_exit_code", map[string]string{"value": fmt.Sprint(a.State.Status), "code": fmt.Sprint(a.State.ExitCode)}, "the container is %s after its start (exit code %d)", a.State.Status, a.State.ExitCode)
	}
	return nil
}

// recreate replaces the container by one created from its own
// configuration (on image when set): create the new one under a
// temporary name, stop the old one, swap the names, start the new one
// when the old one ran, then remove the old one (its volumes stay; its
// anonymous volumes are mounted on the new one by name). Any failure
// before the removal restores the old container.
func (b *Backend) recreate(ctx context.Context, c spi.DockerRef, image string) (*spi.Ref, error) {
	e := b.api()
	var old struct {
		ID         string `json:"Id"`
		State      struct{ Status string }
		Config     map[string]any
		HostConfig map[string]any
		Mounts     []struct {
			Type, Name, Destination string
			RW                      bool
		}
		NetworkSettings struct {
			Networks map[string]struct {
				Aliases    []string
				IPAMConfig any
			}
		}
	}
	if err := e.get(ctx, idPath(c.ID, "/json"), 4<<20, &old); err != nil {
		return nil, err
	}
	if image == "" {
		image, _ = old.Config["Image"].(string)
	}
	if err := checkImages(image); err != nil {
		return nil, err
	}
	if err := b.present(ctx, image); err != nil {
		return nil, err
	}
	for _, n := range []string{c.Name + newSuffix, c.Name + oldSuffix} {
		if err := b.free(ctx, n); err != nil {
			return nil, fault.User(fault.Conflict, "err.detail.docker.left_interrupted_recreate_remove_first", nil, "%v: left by an interrupted recreate; remove it first", err)
		}
	}
	cfg := old.Config
	cfg["Image"] = image
	hc := old.HostConfig
	named := map[string]bool{}
	binds, _ := hc["Binds"].([]any)
	for _, x := range binds {
		if s, ok := x.(string); ok {
			src, _, _ := strings.Cut(s, ":")
			named[src] = true
		}
	}
	ms, _ := hc["Mounts"].([]any)
	for _, x := range ms {
		if m, ok := x.(map[string]any); ok {
			if s, ok := m["Source"].(string); ok {
				named[s] = true
			}
		}
	}
	for _, m := range old.Mounts {
		if m.Type == "volume" && m.Name != "" && !named[m.Name] {
			ms = append(ms, map[string]any{"Type": "volume", "Source": m.Name, "Target": m.Destination, "ReadOnly": !m.RW})
		}
	}
	hc["Mounts"] = ms
	endpoints := map[string]any{}
	for net, ep := range old.NetworkSettings.Networks {
		aliases := slices.DeleteFunc(slices.Clone(ep.Aliases), func(a string) bool { return len(a) == 12 && strings.HasPrefix(c.ID, a) })
		endpoints[net] = map[string]any{"Aliases": aliases, "IPAMConfig": ep.IPAMConfig}
	}
	body := map[string]any{}
	for k, v := range cfg {
		body[k] = v
	}
	body["HostConfig"] = hc
	body["NetworkingConfig"] = map[string]any{"EndpointsConfig": endpoints}
	u := recreateUndo{Name: c.Name, Old: c.ID, Running: running(old.State.Status)}
	var made struct {
		ID string `json:"Id"`
	}
	if err := e.call(ctx, http.MethodPost, "/containers/create?name="+url.QueryEscape(c.Name+newSuffix), nil, body, ActTimeout, 1<<20, &made); err != nil {
		return nil, err
	}
	steps := func() error {
		if u.Running {
			if err := e.post(ctx, idPath(c.ID, "/stop")); err != nil {
				return err
			}
		}
		if err := e.post(ctx, idPath(c.ID, "/rename?name="+url.QueryEscape(c.Name+oldSuffix))); err != nil {
			return err
		}
		if err := e.post(ctx, idPath(made.ID, "/rename?name="+url.QueryEscape(c.Name))); err != nil {
			return err
		}
		if u.Running {
			return b.startChecked(ctx, made.ID)
		}
		return nil
	}
	if err := steps(); err != nil {
		if rerr := b.restore(ctx, u); rerr != nil {
			return nil, fmt.Errorf("%w (restoring the old container: %v)", err, rerr)
		}
		return nil, err
	}
	if err := e.call(ctx, http.MethodDelete, idPath(c.ID, "?v=false"), nil, nil, ActTimeout, 64<<10, nil); err != nil {
		if rerr := b.restore(ctx, u); rerr != nil {
			return nil, fmt.Errorf("%w (restoring the old container: %v)", err, rerr)
		}
		return nil, err
	}
	return &spi.Ref{Kind: spi.RuntimeDocker, Docker: &spi.DockerRef{Name: c.Name, ID: made.ID}}, nil
}

// restore puts the old container of a recreate back: whatever else has
// its name or the temporary name goes, the old one takes its name again
// and starts when it ran. Nothing to restore when the old one is gone
// (the recreate completed).
func (b *Backend) restore(ctx context.Context, u recreateUndo) error {
	e := b.api()
	old, err := b.inspect(ctx, u.Old)
	if errors.Is(err, fault.NotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, n := range []string{u.Name, u.Name + newSuffix} {
		a, err := b.inspect(ctx, n)
		if errors.Is(err, fault.NotFound) || err == nil && a.ID == u.Old {
			continue
		}
		if err != nil {
			return err
		}
		if err := e.call(ctx, http.MethodDelete, idPath(a.ID, "?force=true&v=false"), nil, nil, ActTimeout, 64<<10, nil); err != nil {
			return err
		}
	}
	if strings.TrimPrefix(old.Name, "/") != u.Name {
		if err := e.post(ctx, idPath(u.Old, "/rename?name="+url.QueryEscape(u.Name))); err != nil {
			return err
		}
	}
	if u.Running && !running(old.State.Status) {
		return e.post(ctx, idPath(u.Old, "/start"))
	}
	return nil
}
