package docker

import (
	"archive/tar"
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
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// Extension for the image update hint.
const (
	extImageCheck = "image.check"
)

// Bounds of a container backup stream (api.BackupMaxMount, BackupMaxMounts,
// BackupMaxList: a world test holds them equal).
const (
	BackupMaxMount  = 4 << 30
	BackupMaxMounts = 16
	BackupMaxList   = 200
)

// Entries of a container backup tar stream: the container's configuration
// first, then the data of each mount (the engine's tar of the mount's path).
const (
	backupHeadEntry  = "container.json"
	backupMountEntry = "mounts/%d.tar"
)

var _ spi.DockerBackupStreamer = (*Backend)(nil)

// backupHead is container.json: the container as it was (its inspect
// configuration kept whole) and the mounts the stream holds.
type backupHead struct {
	Container  string          `json:"container"`
	ID         string          `json:"id"`
	Image      string          `json:"image"`
	CreatedAt  int64           `json:"created_at"`
	Config     json.RawMessage `json:"config"`
	HostConfig json.RawMessage `json:"host_config"`
	Mounts     []backupMount   `json:"mounts"`
}

// backupMount is one mount of the backup stream: Entry holds the tar the
// engine gave for Target.
type backupMount struct {
	Type   string `json:"type"`
	Name   string `json:"name,omitempty"`
	Target string `json:"target"`
	Entry  string `json:"entry"`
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
// all of them), sorted by Target for deterministic tar layout.
func (i inspected) mountsOf(names []string) ([]backupMount, error) {
	var picked []struct {
		Type, Name, Destination string
	}
	for _, m := range i.Mounts {
		if (m.Type == "bind" || m.Type == "volume") && (len(names) == 0 || slices.Contains(names, m.Destination)) {
			picked = append(picked, m)
		}
	}
	slices.SortFunc(picked, func(a, b struct{ Type, Name, Destination string }) int {
		return strings.Compare(a.Destination, b.Destination)
	})
	out := make([]backupMount, 0, len(picked))
	for _, m := range picked {
		out = append(out, backupMount{Type: m.Type, Name: m.Name, Target: m.Destination, Entry: fmt.Sprintf(backupMountEntry, len(out))})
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

func validateMounts(mounts []string) error {
	if len(mounts) > BackupMaxMounts {
		return fault.User(fault.Invalid, "err.detail.docker.at_most_mounts", map[string]string{"most": fmt.Sprint(BackupMaxMounts)}, "at most %d mounts", BackupMaxMounts)
	}
	for _, m := range mounts {
		if !filepath.IsAbs(m) || filepath.Clean(m) != m || m == "/" {
			return fault.User(fault.Invalid, "err.detail.docker.mount_is_not_a_container_path", map[string]string{"mount": fmt.Sprint(m)}, "mount %q is not a container path", m)
		}
	}
	return nil
}

// StreamContainerBackup streams a deterministic tar (container.json + mounts/%d.tar)
// for the container referenced by r directly to w, with no gzip and no local archive file.
func (b *Backend) StreamContainerBackup(ctx context.Context, r *spi.Ref, mounts []string, w io.Writer) error {
	c, err := object(r, "backup")
	if err != nil {
		return err
	}
	if err := validateMounts(mounts); err != nil {
		return err
	}
	var a inspected
	if err := b.api().get(ctx, idPath(c.ID, "/json"), 4<<20, &a); err != nil {
		return err
	}
	picked, err := a.mountsOf(mounts)
	if err != nil {
		return err
	}
	head := backupHead{
		Container:  strings.TrimPrefix(a.Name, "/"),
		ID:         a.ID,
		Image:      a.image(),
		CreatedAt:  b.Clock.Now().Unix(),
		Config:     a.Config,
		HostConfig: a.HostConfig,
		Mounts:     picked,
	}
	if head.Mounts == nil {
		head.Mounts = []backupMount{}
	}
	tw := tar.NewWriter(w)
	raw, err := json.MarshalIndent(head, "", "  ")
	if err != nil {
		return err
	}
	fixedTime := time.Unix(0, 0).UTC()
	if err := tw.WriteHeader(&tar.Header{Name: backupHeadEntry, Mode: 0o600, Size: int64(len(raw)), ModTime: fixedTime}); err != nil {
		return err
	}
	if _, err := tw.Write(raw); err != nil {
		return err
	}
	for _, m := range head.Mounts {
		if err := b.streamMountToTar(ctx, tw, c.ID, m, fixedTime); err != nil {
			return err
		}
	}
	return tw.Close()
}

func (b *Backend) streamMountToTar(ctx context.Context, tw *tar.Writer, id string, m backupMount, modTime time.Time) error {
	res, err := b.api().stream(ctx, idPath(id, "/archive?path="+url.QueryEscape(m.Target)))
	if err != nil {
		return fmt.Errorf("reading %s: %w", m.Target, err)
	}
	defer res.Body.Close()

	// Spool the mount tar to a restricted 0600 temporary file so its exact size
	// can be written into the outer tar header without buffering in RAM.
	tmp, err := os.CreateTemp("", "airctl-mnt-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	n, err := io.Copy(tmp, io.LimitReader(res.Body, BackupMaxMount+1))
	if err != nil {
		return fmt.Errorf("reading %s: %w", m.Target, err)
	}
	if n > BackupMaxMount {
		return fault.User(fault.SafetyCheck, "err.detail.docker.data_larger_bytes", map[string]string{"path": fmt.Sprint(m.Target), "max": fmt.Sprint(int64(BackupMaxMount))}, "the data at %s is larger than %d bytes", m.Target, int64(BackupMaxMount))
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{Name: m.Entry, Mode: 0o600, Size: n, ModTime: modTime}); err != nil {
		return err
	}
	_, err = io.Copy(tw, io.LimitReader(tmp, n))
	return err
}

// StreamContainerRestore reads a decrypted tar stream (container.json + mounts/%d.tar)
// and restores mount data into the container. When createJSON is empty, it performs
// a local in-place restore (stop if running -> putMounts -> start if was running).
// When createJSON is non-empty, it performs a remapped container rebuild (left stopped).
func (b *Backend) StreamContainerRestore(ctx context.Context, r *spi.Ref, mounts []string, createJSON []byte, src io.Reader) (*spi.Ref, error) {
	if err := validateMounts(mounts); err != nil {
		return nil, err
	}
	tr := tar.NewReader(src)
	h, err := tr.Next()
	if err != nil || h.Name != backupHeadEntry || h.Size > 4<<20 {
		return nil, fault.User(fault.SafetyCheck, "err.detail.docker.archive_does_not_start_with", map[string]string{"archive": "stream", "value": fmt.Sprint(backupHeadEntry)}, "backup stream does not start with %s", backupHeadEntry)
	}
	var head backupHead
	if err := json.NewDecoder(io.LimitReader(tr, h.Size)).Decode(&head); err != nil {
		return nil, fault.User(fault.SafetyCheck, "err.detail.docker.archive", map[string]string{"name": "stream"}, "backup stream %s: %v", backupHeadEntry, err)
	}
	if len(createJSON) > 0 {
		var create createParams
		if err := decode(createJSON, &create); err != nil {
			return nil, err
		}
		return b.restoreStreamRemapped(ctx, r, head, tr, mounts, create)
	}
	c, err := object(r, "restore")
	if err != nil {
		return nil, err
	}
	var a inspected
	if err := b.api().get(ctx, idPath(c.ID, "/json"), 4<<20, &a); err != nil {
		return nil, err
	}
	if img := a.image(); img != head.Image {
		return nil, fault.User(fault.Conflict, "err.detail.docker.archive_made_image_container_runs_recreate", map[string]string{"archive": "snapshot", "image": fmt.Sprint(head.Image), "runs": fmt.Sprint(img), "value": fmt.Sprint(head.Image)}, "snapshot was made from image %s; the container runs %s (recreate it from %s first)", head.Image, img, head.Image)
	}
	pick, err := selectRestoreMounts(head, mounts)
	if err != nil {
		return nil, err
	}
	for _, m := range pick {
		if !slices.ContainsFunc(a.Mounts, func(x struct{ Type, Name, Destination string }) bool { return x.Destination == m.Target }) {
			return nil, fault.User(fault.Conflict, "err.detail.docker.container_mount_any_more", map[string]string{"value": fmt.Sprint(m.Target)}, "the container has no mount at %s any more", m.Target)
		}
	}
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

func selectRestoreMounts(head backupHead, mounts []string) ([]backupMount, error) {
	var pick []backupMount
	for _, m := range head.Mounts {
		if len(mounts) == 0 || slices.Contains(mounts, m.Target) {
			pick = append(pick, m)
		}
	}
	for _, n := range mounts {
		if !slices.ContainsFunc(pick, func(m backupMount) bool { return m.Target == n }) {
			return nil, fault.User(fault.Invalid, "err.detail.docker.archive_holds_no_data_for", map[string]string{"archive": "snapshot", "value": fmt.Sprint(n)}, "snapshot holds no data for %s", n)
		}
	}
	if len(pick) == 0 {
		return nil, fault.User(fault.Invalid, "err.detail.docker.archive_holds_no_mount_data", map[string]string{"archive": "snapshot"}, "snapshot holds no mount data")
	}
	return pick, nil
}

func (b *Backend) restoreStreamRemapped(ctx context.Context, r *spi.Ref, head backupHead, tr *tar.Reader, mounts []string, create createParams) (*spi.Ref, error) {
	if err := checkImages(create.Image); err != nil {
		return nil, err
	}
	if create.Image != head.Image {
		return nil, fault.User(fault.Conflict, "err.detail.docker.archive_made_image_create_uses", map[string]string{"archive": "snapshot", "image": fmt.Sprint(head.Image), "uses": fmt.Sprint(create.Image)}, "snapshot was made from image %s; create uses %s", head.Image, create.Image)
	}
	pick, err := selectRestoreMounts(head, mounts)
	if err != nil {
		return nil, err
	}
	for _, m := range pick {
		if !slices.ContainsFunc(create.Mounts, func(x mountSpec) bool { return x.Target == m.Target }) {
			return nil, fault.User(fault.Conflict, "err.detail.docker.create_mount_archive_data", map[string]string{"value": fmt.Sprint(m.Target)}, "create has no mount at %s for snapshot data", m.Target)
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
	return &spi.Ref{Kind: spi.RuntimeDocker, Docker: &spi.DockerRef{Name: final, ID: madeID}}, nil
}

func restoreOldRef(r *spi.Ref) (spi.DockerRef, bool, error) {
	c, err := object(r, "restore")
	if err == nil {
		return c, true, nil
	}
	if errors.Is(err, fault.NotFound) {
		return spi.DockerRef{}, false, nil
	}
	return spi.DockerRef{}, false, err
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
