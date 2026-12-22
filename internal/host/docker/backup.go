package docker

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/fsx"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Extensions of backup and restore, and the image update hint.
const (
	extBackup     = "backup"
	extRestore    = "restore"
	extBackups    = "backup.list"
	extImageCheck = "image.check"
)

// Bounds of an archive (api.BackupMaxMount, BackupMaxMounts,
// BackupMaxList: a world test holds them equal).
const (
	BackupMaxMount  = 4 << 30
	BackupMaxMounts = 16
	BackupMaxList   = 200
)

// Entries of an archive: the container's configuration first, then the
// data of each mount (the engine's tar of the mount's path).
const (
	backupHeadEntry  = "container.json"
	backupMountEntry = "mounts/%d.tar"
)

// backupParams is the payload of backup and restore.
type backupParams struct {
	Name    string        `json:"name"`
	Archive string        `json:"archive"`
	Mounts  []string      `json:"mounts,omitempty"`
	Create  *createParams `json:"create,omitempty"`
}

// backupHead is container.json: the container as it was (its inspect
// configuration kept whole) and the mounts the archive holds.
type backupHead struct {
	Container  string          `json:"container"`
	ID         string          `json:"id"`
	Image      string          `json:"image"`
	CreatedAt  int64           `json:"created_at"`
	Config     json.RawMessage `json:"config"`
	HostConfig json.RawMessage `json:"host_config"`
	Mounts     []backupMount   `json:"mounts"`
}

// backupMount is one mount of the archive: Entry holds the tar the
// engine gave for Target.
type backupMount struct {
	Type   string `json:"type"`
	Name   string `json:"name,omitempty"`
	Target string `json:"target"`
	Entry  string `json:"entry"`
}

// archiveName: a plain *.tar.gz file name.
func archiveName(name string) error {
	if name == "" || path.Base(name) != name || strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".tar.gz") || len(name) > 200 {
		return fault.User(fault.Invalid, "err.detail.docker.is_not_an_archive_file_name", map[string]string{"name": fmt.Sprint(name)}, "%q is not an archive file name", name)
	}
	return nil
}

func (b *Backend) decodeBackup(params []byte) (backupParams, error) {
	var p backupParams
	if err := decode(params, &p); err != nil {
		return p, err
	}
	if err := validate.ServiceName(p.Name); err != nil {
		return p, err
	}
	if err := archiveName(p.Archive); err != nil {
		return p, err
	}
	if len(p.Mounts) > BackupMaxMounts {
		return p, fault.User(fault.Invalid, "err.detail.docker.at_most_mounts", map[string]string{"most": fmt.Sprint(BackupMaxMounts)}, "at most %d mounts", BackupMaxMounts)
	}
	for _, m := range p.Mounts {
		if !filepath.IsAbs(m) || filepath.Clean(m) != m || m == "/" {
			return p, fault.User(fault.Invalid, "err.detail.docker.mount_is_not_a_container_path", map[string]string{"mount": fmt.Sprint(m)}, "mount %q is not a container path", m)
		}
	}
	if b.Archives == "" {
		return p, fault.User(fault.Unsupported, "err.detail.docker.host_agent_archive_directory", nil, "the host agent has no archive directory")
	}
	return p, nil
}

// archiveDir opens the service's archive directory (created 0700 when
// missing; an existing one keeps its mode and owner).
func (b *Backend) archiveDir(service string, create bool) (*fsx.Dir, error) {
	root, err := fsx.OpenDir(b.Archives)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	d, err := root.OpenDir(service)
	if err == nil || !create || !fsx.IsNotExist(err) {
		return d, err
	}
	d, _, err = root.EnsureDir(service, 0o700, -1, -1)
	return d, err
}

// inspected is the container's configuration as backup keeps it.
type inspected struct {
	ID         string `json:"Id"`
	Name       string
	State      struct{ Status string }
	Config     json.RawMessage
	HostConfig json.RawMessage
	Mounts     []struct {
		Type, Name, Destination string
	}
}

func (i inspected) image() string {
	var c struct{ Image string }
	_ = json.Unmarshal(i.Config, &c)
	return c.Image
}

// mountsOf picks the container's bind and volume mounts named (none:
// all of them).
func (i inspected) mountsOf(names []string) ([]backupMount, error) {
	var out []backupMount
	for _, m := range i.Mounts {
		if (m.Type == "bind" || m.Type == "volume") && (len(names) == 0 || slices.Contains(names, m.Destination)) {
			out = append(out, backupMount{Type: m.Type, Name: m.Name, Target: m.Destination, Entry: fmt.Sprintf(backupMountEntry, len(out))})
		}
	}
	for _, n := range names {
		if !slices.ContainsFunc(out, func(m backupMount) bool { return m.Target == n }) {
			return nil, fault.User(fault.Invalid, "err.detail.docker.container_bind_volume_mount", map[string]string{"value": fmt.Sprint(n)}, "the container has no bind or volume mount at %s", n)
		}
	}
	if len(out) > BackupMaxMounts {
		return nil, fault.User(fault.Invalid, "err.detail.docker.container_more_mounts_name_ones_keep", map[string]string{"value": fmt.Sprint(BackupMaxMounts)}, "the container has more than %d mounts: name the ones to keep", BackupMaxMounts)
	}
	return out, nil
}

// backupUndoOf: the archive must not exist yet; the undo removes it.
func (b *Backend) backupUndoOf(r *spi.Ref, params []byte) ([]byte, error) {
	if _, err := object(r, extBackup); err != nil {
		return nil, err
	}
	p, err := b.decodeBackup(params)
	if err != nil {
		return nil, err
	}
	if ok, _ := fsx.Exists(filepath.Join(b.Archives, p.Name, p.Archive)); ok {
		return nil, fault.User(fault.Conflict, "err.detail.docker.archive_of_service_exists", map[string]string{"archive": fmt.Sprint(p.Archive), "service": fmt.Sprint(p.Name)}, "archive %s of service %s exists", p.Archive, p.Name)
	}
	return json.Marshal(p)
}

// backup writes the archive: container.json, then each mount's data as
// the engine gives it (GET /containers/{id}/archive), into a partial
// file renamed into place at the end.
func (b *Backend) backup(ctx context.Context, r *spi.Ref, params []byte) error {
	c, err := object(r, extBackup)
	if err != nil {
		return err
	}
	p, err := b.decodeBackup(params)
	if err != nil {
		return err
	}
	var a inspected
	if err := b.api().get(ctx, idPath(c.ID, "/json"), 4<<20, &a); err != nil {
		return err
	}
	mounts, err := a.mountsOf(p.Mounts)
	if err != nil {
		return err
	}
	head := backupHead{Container: strings.TrimPrefix(a.Name, "/"), ID: a.ID, Image: a.image(), CreatedAt: b.Clock.Now().Unix(),
		Config: a.Config, HostConfig: a.HostConfig, Mounts: mounts}
	if head.Mounts == nil {
		head.Mounts = []backupMount{}
	}
	d, err := b.archiveDir(p.Name, true)
	if err != nil {
		return err
	}
	defer d.Close()
	partial := "." + p.Archive + ".partial"
	scratch := "." + p.Archive + ".mount"
	_ = d.Remove(partial)
	_ = d.Remove(scratch)
	defer func() { _ = d.Remove(scratch) }()
	f, err := d.OpenWriter(partial, 0o600, -1, -1)
	if err != nil {
		return err
	}
	werr := b.writeArchive(ctx, d, scratch, f, c.ID, head)
	cerr := f.Close()
	if werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = d.Remove(partial)
		return werr
	}
	return d.Rename(partial, p.Archive)
}

func (b *Backend) writeArchive(ctx context.Context, d *fsx.Dir, scratch string, f io.Writer, id string, head backupHead) error {
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	raw, err := json.MarshalIndent(head, "", "  ")
	if err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{Name: backupHeadEntry, Mode: 0o600, Size: int64(len(raw)), ModTime: b.Clock.Now()}); err != nil {
		return err
	}
	if _, err := tw.Write(raw); err != nil {
		return err
	}
	for _, m := range head.Mounts {
		if err := b.addMount(ctx, d, scratch, tw, id, m); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

// addMount spools the engine's tar of the mount to scratch (its size goes
// first in the archive's header), then copies it in.
func (b *Backend) addMount(ctx context.Context, d *fsx.Dir, scratch string, tw *tar.Writer, id string, m backupMount) error {
	res, err := b.api().stream(ctx, idPath(id, "/archive?path="+url.QueryEscape(m.Target)))
	if err != nil {
		return fmt.Errorf("reading %s: %w", m.Target, err)
	}
	defer res.Body.Close()
	_ = d.Remove(scratch)
	s, err := d.OpenWriter(scratch, 0o600, -1, -1)
	if err != nil {
		return err
	}
	n, err := io.Copy(s, io.LimitReader(res.Body, BackupMaxMount+1))
	if cerr := s.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("reading %s: %w", m.Target, err)
	}
	if n > BackupMaxMount {
		return fault.User(fault.SafetyCheck, "err.detail.docker.data_larger_bytes", map[string]string{"path": fmt.Sprint(m.Target), "max": fmt.Sprint(int64(BackupMaxMount))}, "the data at %s is larger than %d bytes", m.Target, int64(BackupMaxMount))
	}
	spool, _, err := d.OpenFile(scratch)
	if err != nil {
		return err
	}
	defer spool.Close()
	if err := tw.WriteHeader(&tar.Header{Name: m.Entry, Mode: 0o600, Size: n, ModTime: b.Clock.Now()}); err != nil {
		return err
	}
	_, err = io.Copy(tw, io.LimitReader(spool, n))
	return err
}

// backupUndo removes the archive (and what a crash left of it).
func (b *Backend) backupUndo(undo []byte) error {
	var p backupParams
	if err := jsonstrict.Decode(undo, &p); err != nil {
		return err
	}
	d, err := b.archiveDir(p.Name, false)
	if fsx.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer d.Close()
	for _, n := range []string{p.Archive, "." + p.Archive + ".partial", "." + p.Archive + ".mount"} {
		if err := d.Remove(n); err != nil {
			return err
		}
	}
	return nil
}

// backupDone: the archive is in place.
func (b *Backend) backupDone(params []byte) (bool, error) {
	p, err := b.decodeBackup(params)
	if err != nil {
		return false, err
	}
	return fsx.Exists(filepath.Join(b.Archives, p.Name, p.Archive))
}

// openArchive opens a service's archive and reads its container.json.
func (b *Backend) openArchive(service, archive string) (*tar.Reader, backupHead, func(), error) {
	var head backupHead
	d, err := b.archiveDir(service, false)
	if err != nil {
		if fsx.IsNotExist(err) {
			return nil, head, nil, fault.User(fault.NotFound, "err.detail.service.has_no_archive", map[string]string{"service": fmt.Sprint(service), "archive": fmt.Sprint(archive)}, "service %s has no archive %s", service, archive)
		}
		return nil, head, nil, err
	}
	defer d.Close()
	f, _, err := d.OpenFile(archive)
	if fsx.IsNotExist(err) {
		return nil, head, nil, fault.User(fault.NotFound, "err.detail.service.has_no_archive", map[string]string{"service": fmt.Sprint(service), "archive": fmt.Sprint(archive)}, "service %s has no archive %s", service, archive)
	}
	if err != nil {
		return nil, head, nil, err
	}
	gz, err := gzip.NewReader(f)
	if err != nil {
		f.Close()
		return nil, head, nil, fault.User(fault.SafetyCheck, "err.detail.docker.archive", map[string]string{"name": fmt.Sprint(archive)}, "archive %s: %v", archive, err)
	}
	done := func() { gz.Close(); f.Close() }
	tr := tar.NewReader(gz)
	h, err := tr.Next()
	if err != nil || h.Name != backupHeadEntry || h.Size > 4<<20 {
		done()
		return nil, head, nil, fault.User(fault.SafetyCheck, "err.detail.docker.archive_does_not_start_with", map[string]string{"archive": fmt.Sprint(archive), "value": fmt.Sprint(backupHeadEntry)}, "archive %s does not start with %s", archive, backupHeadEntry)
	}
	if err := json.NewDecoder(io.LimitReader(tr, h.Size)).Decode(&head); err != nil {
		done()
		return nil, head, nil, fault.User(fault.SafetyCheck, "err.detail.docker.archive", map[string]string{"name": fmt.Sprint(archive)}, "archive %s: %s: %v", archive, backupHeadEntry, err)
	}
	return tr, head, done, nil
}

// backups lists the service's archives, newest first.
func (b *Backend) backups(r *spi.Ref, params []byte) ([]byte, error) {
	if _, err := object(r, extBackups); err != nil {
		return nil, err
	}
	var q struct {
		Name string `json:"name"`
	}
	if err := decode(params, &q); err != nil {
		return nil, err
	}
	if err := validate.ServiceName(q.Name); err != nil {
		return nil, err
	}
	type archive struct {
		Archive   string   `json:"archive"`
		Size      int64    `json:"size"`
		CreatedAt int64    `json:"created_at"`
		Container string   `json:"container"`
		Image     string   `json:"image"`
		Mounts    []string `json:"mounts"`
	}
	out := []archive{}
	d, err := b.archiveDir(q.Name, false)
	if err != nil && !fsx.IsNotExist(err) {
		return nil, err
	}
	if err == nil {
		names, err := d.Names()
		d.Close()
		if err != nil {
			return nil, err
		}
		for _, n := range names {
			if archiveName(n) != nil {
				continue
			}
			_, head, done, err := b.openArchive(q.Name, n)
			if err != nil {
				continue // a service directory's archive, or not one of ours
			}
			done()
			st, err := os.Lstat(filepath.Join(b.Archives, q.Name, n))
			if err != nil {
				continue
			}
			a := archive{Archive: n, Size: st.Size(), CreatedAt: head.CreatedAt, Container: head.Container, Image: head.Image, Mounts: []string{}}
			for _, m := range head.Mounts {
				a.Mounts = append(a.Mounts, m.Target)
			}
			out = append(out, a)
		}
	}
	slices.SortFunc(out, func(x, y archive) int {
		if x.CreatedAt != y.CreatedAt {
			return int(y.CreatedAt - x.CreatedAt)
		}
		return strings.Compare(y.Archive, x.Archive)
	})
	if len(out) > BackupMaxList {
		out = out[:BackupMaxList]
	}
	return json.Marshal(map[string]any{"archives": out})
}

// restoreArchiveTarget checks a restore: the archive was made from the image
// the container runs, and each mount restored is one the container still
// has at the same path.
func (b *Backend) restoreArchiveTarget(ctx context.Context, r *spi.Ref, params []byte) (spi.DockerRef, backupParams, inspected, []backupMount, error) {
	var a inspected
	c, err := object(r, extRestore)
	if err != nil {
		return c, backupParams{}, a, nil, err
	}
	p, err := b.decodeBackup(params)
	if err != nil {
		return c, p, a, nil, err
	}
	_, head, done, err := b.openArchive(p.Name, p.Archive)
	if err != nil {
		return c, p, a, nil, err
	}
	done()
	if err := b.api().get(ctx, idPath(c.ID, "/json"), 4<<20, &a); err != nil {
		return c, p, a, nil, err
	}
	if img := a.image(); img != head.Image {
		return c, p, a, nil, fault.User(fault.Conflict, "err.detail.docker.archive_made_image_container_runs_recreate", map[string]string{"archive": fmt.Sprint(p.Archive), "image": fmt.Sprint(head.Image), "runs": fmt.Sprint(img), "value": fmt.Sprint(head.Image)}, "archive %s was made from image %s; the container runs %s (recreate it from %s first)", p.Archive, head.Image, img, head.Image)
	}
	var pick []backupMount
	for _, m := range head.Mounts {
		if len(p.Mounts) == 0 || slices.Contains(p.Mounts, m.Target) {
			pick = append(pick, m)
		}
	}
	for _, n := range p.Mounts {
		if !slices.ContainsFunc(pick, func(m backupMount) bool { return m.Target == n }) {
			return c, p, a, nil, fault.User(fault.Invalid, "err.detail.docker.archive_holds_no_data_for", map[string]string{"archive": fmt.Sprint(p.Archive), "value": fmt.Sprint(n)}, "archive %s holds no data for %s", p.Archive, n)
		}
	}
	for _, m := range pick {
		if !slices.ContainsFunc(a.Mounts, func(x struct{ Type, Name, Destination string }) bool { return x.Destination == m.Target }) {
			return c, p, a, nil, fault.User(fault.Conflict, "err.detail.docker.container_mount_any_more", map[string]string{"value": fmt.Sprint(m.Target)}, "the container has no mount at %s any more", m.Target)
		}
	}
	if len(pick) == 0 {
		return c, p, a, nil, fault.User(fault.Invalid, "err.detail.docker.archive_holds_no_mount_data", map[string]string{"archive": fmt.Sprint(p.Archive)}, "archive %s holds no mount data", p.Archive)
	}
	return c, p, a, pick, nil
}

// restoreArchive puts each mount data back. Without Create it stops the
// existing container while writing and starts it again when it ran (local
// restore). With Create it removes the old container, creates one from the
// remapped contract, writes mounts into it, (cross-node remapped restore, never started); the new Ref is returned
// so the host agent registration follows the container.
func (b *Backend) restoreArchive(ctx context.Context, r *spi.Ref, params []byte) (*spi.Ref, error) {
	p, err := b.decodeBackup(params)
	if err != nil {
		return nil, err
	}
	if p.Create != nil {
		return b.restoreArchiveRemapped(ctx, r, p)
	}
	c, _, a, pick, err := b.restoreArchiveTarget(ctx, r, params)
	if err != nil {
		return nil, err
	}
	tr, _, done, err := b.openArchive(p.Name, p.Archive)
	if err != nil {
		return nil, err
	}
	defer done()
	wasRunning := running(a.State.Status)
	if wasRunning {
		if err := b.api().post(ctx, idPath(c.ID, "/stop")); err != nil {
			return nil, err
		}
	}
	rerr := b.putMounts(ctx, tr, c.ID, pick)
	if wasRunning {
		if err := b.api().post(ctx, idPath(c.ID, "/start")); err != nil && rerr == nil {
			rerr = err
		}
	}
	return nil, rerr
}

// restoreArchiveRemapped rebuilds the managed container from Create without
// starting it: create under a temporary name (NoStart), write archive mounts,
// then rename into place and remove the old container. The old container stays
// until the swap succeeds; swap failures call recreate's restore so the old
// container regains its name and running state. Remaps sidecar is removed on
// success so a later local restore does not re-apply remaps.
func (b *Backend) restoreArchiveRemapped(ctx context.Context, r *spi.Ref, p backupParams) (*spi.Ref, error) {
	create := *p.Create
	if err := checkImages(create.Image); err != nil {
		return nil, err
	}
	tr, head, done, err := b.openArchive(p.Name, p.Archive)
	if err != nil {
		return nil, err
	}
	defer done()
	if create.Image != head.Image {
		return nil, fault.User(fault.Conflict, "err.detail.docker.archive_made_image_create_uses", map[string]string{"archive": fmt.Sprint(p.Archive), "image": fmt.Sprint(head.Image), "uses": fmt.Sprint(create.Image)}, "archive %s was made from image %s; create uses %s", p.Archive, head.Image, create.Image)
	}
	var pick []backupMount
	for _, m := range head.Mounts {
		if len(p.Mounts) == 0 || slices.Contains(p.Mounts, m.Target) {
			pick = append(pick, m)
		}
	}
	for _, n := range p.Mounts {
		if !slices.ContainsFunc(pick, func(m backupMount) bool { return m.Target == n }) {
			return nil, fault.User(fault.Invalid, "err.detail.docker.archive_holds_no_data_for", map[string]string{"archive": fmt.Sprint(p.Archive), "value": fmt.Sprint(n)}, "archive %s holds no data for %s", p.Archive, n)
		}
	}
	if len(pick) == 0 {
		return nil, fault.User(fault.Invalid, "err.detail.docker.archive_holds_no_mount_data", map[string]string{"archive": fmt.Sprint(p.Archive)}, "archive %s holds no mount data", p.Archive)
	}
	for _, m := range pick {
		if !slices.ContainsFunc(create.Mounts, func(x mountSpec) bool { return x.Target == m.Target }) {
			return nil, fault.User(fault.Conflict, "err.detail.docker.create_mount_archive_data", map[string]string{"value": fmt.Sprint(m.Target)}, "create has no mount at %s for archive data", m.Target)
		}
	}
	final := create.Container
	old, hasOld, err := restoreOldRef(r)
	if err != nil {
		return nil, err
	}
	for _, n := range []string{final + newSuffix, final + oldSuffix} {
		if err := b.free(ctx, n); err != nil {
			return nil, fault.User(fault.Conflict, "err.detail.docker.left_by_an_interrupted_remapped_restore", nil, "%v: left by an interrupted remapped restore; remove it first", err)
		}
	}
	temp := create
	temp.Container = final + newSuffix
	temp.NoStart = true
	ref, err := b.create(ctx, temp)
	if err != nil {
		return nil, err
	}
	if err := b.putMounts(ctx, tr, ref.Docker.ID, pick); err != nil {
		_ = b.api().call(ctx, http.MethodDelete, idPath(ref.Docker.ID, "?force=true&v=true"), nil, nil, ActTimeout, 64<<10, nil)
		return nil, err
	}
	e := b.api()
	if !hasOld {
		if err := e.post(ctx, idPath(ref.Docker.ID, "/rename?name="+url.QueryEscape(final))); err != nil {
			_ = e.call(ctx, http.MethodDelete, idPath(ref.Docker.ID, "?force=true&v=true"), nil, nil, ActTimeout, 64<<10, nil)
			return nil, err
		}
		b.removeRemapsSidecar(p.Name, p.Archive)
		return &spi.Ref{Kind: spi.RuntimeDocker, Docker: &spi.DockerRef{Name: final, ID: ref.Docker.ID}}, nil
	}
	inspected, err := b.inspect(ctx, old.ID)
	if err != nil {
		_ = e.call(ctx, http.MethodDelete, idPath(ref.Docker.ID, "?force=true&v=true"), nil, nil, ActTimeout, 64<<10, nil)
		return nil, err
	}
	u := recreateUndo{Name: final, Old: old.ID, Running: running(inspected.State.Status)}
	madeID := ref.Docker.ID
	steps := func() error {
		if u.Running {
			if err := e.post(ctx, idPath(old.ID, "/stop")); err != nil {
				return err
			}
		}
		if err := e.post(ctx, idPath(old.ID, "/rename?name="+url.QueryEscape(final+oldSuffix))); err != nil {
			return err
		}
		return e.post(ctx, idPath(madeID, "/rename?name="+url.QueryEscape(final)))
	}
	if err := steps(); err != nil {
		if rerr := b.restore(ctx, u); rerr != nil {
			return nil, fmt.Errorf("%w (restoring the old container: %v)", err, rerr)
		}
		return nil, err
	}
	if err := e.call(ctx, http.MethodDelete, idPath(old.ID, "?v=false"), nil, nil, ActTimeout, 64<<10, nil); err != nil {
		if rerr := b.restore(ctx, u); rerr != nil {
			return nil, fmt.Errorf("%w (restoring the old container: %v)", err, rerr)
		}
		return nil, err
	}
	b.removeRemapsSidecar(p.Name, p.Archive)
	return &spi.Ref{Kind: spi.RuntimeDocker, Docker: &spi.DockerRef{Name: final, ID: madeID}}, nil
}

func restoreOldRef(r *spi.Ref) (spi.DockerRef, bool, error) {
	c, err := object(r, extRestore)
	if err == nil {
		return c, true, nil
	}
	if errors.Is(err, fault.NotFound) {
		return spi.DockerRef{}, false, nil
	}
	return spi.DockerRef{}, false, err
}

func (b *Backend) removeRemapsSidecar(service, archive string) {
	if b.Archives == "" || service == "" || archive == "" {
		return
	}
	_ = os.Remove(filepath.Join(b.Archives, service, archive+".remaps.json"))
}
func (b *Backend) putMounts(ctx context.Context, tr *tar.Reader, id string, pick []backupMount) error {
	left := map[string]backupMount{}
	for _, m := range pick {
		left[m.Entry] = m
	}
	for len(left) > 0 {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return fault.User(fault.SafetyCheck, "err.detail.docker.archive_ends_data_mounts", map[string]string{"value": fmt.Sprint(len(left))}, "the archive ends before the data of %d mounts", len(left))
		}
		if err != nil {
			return fault.User(fault.SafetyCheck, "err.detail.docker.archive_unreadable", nil, "archive: %v", err)
		}
		m, ok := left[h.Name]
		if !ok {
			continue
		}
		delete(left, h.Name)
		if err := b.api().upload(ctx, idPath(id, "/archive?path="+url.QueryEscape(path.Dir(m.Target))), io.LimitReader(tr, h.Size)); err != nil {
			return fmt.Errorf("restoring %s: %w", m.Target, err)
		}
	}
	return nil
}

// imageCheck compares the digests the engine has for the container's
// image with the registry's digest of its tag (GET /distribution).
func (b *Backend) imageCheck(ctx context.Context, r *spi.Ref) ([]byte, error) {
	c, err := object(r, extImageCheck)
	if err != nil {
		return nil, err
	}
	if b.api().currentFlavor() == FlavorPodman {
		return nil, fault.User(fault.Unsupported, "err.detail.docker.podman_image_check", nil, "%s", NoPodmanImageCheck)
	}
	var a inspected
	if err := b.api().get(ctx, idPath(c.ID, "/json"), 4<<20, &a); err != nil {
		return nil, err
	}
	ref := a.image()
	if ref == "" || strings.Contains(ref, "@") {
		return nil, fault.User(fault.Unsupported, "err.detail.docker.container_s_image_pinned_digest_nothing", map[string]string{"image": fmt.Sprint(ref)}, "the container's image %q is pinned by digest: nothing to update", ref)
	}
	var img struct{ RepoDigests []string }
	if err := b.api().get(ctx, imagePath(ref, "/json"), 1<<20, &img); err != nil {
		return nil, err
	}
	var dist struct{ Descriptor struct{ Digest string } }
	if err := b.api().get(ctx, "/distribution/"+ref+"/json", 1<<20, &dist); err != nil {
		return nil, err
	}
	local := []string{}
	update := dist.Descriptor.Digest != ""
	for _, d := range img.RepoDigests {
		_, dg, _ := strings.Cut(d, "@")
		local = append(local, dg)
		if dg == dist.Descriptor.Digest {
			update = false
		}
	}
	return json.Marshal(map[string]any{"image": ref, "local": local, "remote": dist.Descriptor.Digest, "update": update})
}
