package observe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

const backupStreamChunkBytes = 64 * 1024

type emitStreamWriter struct {
	emit func(any) error
	h    interface {
		io.Writer
		Sum([]byte) []byte
	}
	total int64
}

func (e *emitStreamWriter) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		n := len(p)
		if n > backupStreamChunkBytes {
			n = backupStreamChunkBytes
		}
		chunk := append([]byte(nil), p[:n]...)
		if err := e.emit(api.StateBackupStreamFrame{Data: chunk}); err != nil {
			return written, err
		}
		_, _ = e.h.Write(chunk)
		e.total += int64(n)
		written += n
		p = p[n:]
	}
	return written, nil
}

func (m *Module) findRegistration(ctx context.Context, name string) (machine.Service, error) {
	if err := validate.ServiceName(name); err != nil {
		return machine.Service{}, err
	}
	regs, err := m.Registry.All(ctx)
	if err != nil {
		return machine.Service{}, err
	}
	for _, r := range regs {
		if r.Name == name {
			return r, nil
		}
	}
	return machine.Service{}, fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "service", "name": name}, "service %s is not registered", name)
}

func (m *Module) allowedHostRoots(ctx context.Context) []string {
	var out []string
	if m.Host.Root != "" {
		out = append(out, m.Host.Root)
	}
	if m.Root != "" && m.Root != m.Host.Root {
		out = append(out, m.Root)
	}
	if m.Roots != nil {
		if cat, err := m.Roots.Catalog(ctx); err == nil {
			for _, rt := range cat.Roots() {
				if rt.Path != "" {
					out = append(out, rt.Path)
				}
			}
		}
	}
	return out
}

func (m *Module) serviceDir(ctx context.Context, reg machine.Service) (string, error) {
	if !reg.HasDir() {
		return "", fault.User(fault.Conflict, "err.detail.service.has_no_service_directory", map[string]string{"service": reg.Name}, "service %s has no service directory", reg.Name)
	}
	if reg.ExpectDir != "" {
		return reg.ExpectDir, nil
	}
	if m.Root != "" {
		return path.Join(m.Root, reg.Home, reg.Name), nil
	}
	if m.Host.Root != "" {
		return path.Join(m.Host.Root, reg.Home, reg.Name), nil
	}
	return "", fault.User(fault.Unsupported, "err.detail.service.has_no_service_directory", map[string]string{"service": reg.Name}, "service %s directory root is not configured", reg.Name)
}

// backupStream streams a deterministic tar for service_docker, service_systemd_dir,
// or host_paths directly over the control↔host link without touching local .tar.gz files.
func (m *Module) backupStream(c *module.Call) (any, error) {
	p := c.Params.(*api.StateBackupStreamParams)
	if c.Emit == nil {
		return nil, fault.User(fault.Internal, "err.detail.internal", nil, "state.backup.stream requires streaming emit")
	}
	ew := &emitStreamWriter{emit: c.Emit, h: sha256.New()}
	switch p.SourceKind {
	case "service_docker":
		reg, err := m.findRegistration(c.Ctx, p.ServiceName)
		if err != nil {
			return nil, err
		}
		if spi.RuntimeKind(reg.Ref.Kind) != spi.RuntimeDocker {
			return nil, fault.User(fault.Unsupported, "err.detail.service.is_not_a_docker_service", map[string]string{"service": p.ServiceName}, "service %s is not a docker service", p.ServiceName)
		}
		b, err := m.Backends.For(spi.RuntimeDocker)
		if err != nil {
			return nil, err
		}
		ds, ok := b.(spi.DockerBackupStreamer)
		if !ok {
			return nil, fault.User(fault.Unsupported, "err.detail.internal", nil, "docker backend does not support streaming backup")
		}
		ref := module.BackendRef(reg.Ref)
		if err := ds.StreamContainerBackup(c.Ctx, &ref, p.Mounts, ew); err != nil {
			return nil, err
		}
	case "service_systemd_dir":
		reg, err := m.findRegistration(c.Ctx, p.ServiceName)
		if err != nil {
			return nil, err
		}
		dir, err := m.serviceDir(c.Ctx, reg)
		if err != nil {
			return nil, err
		}
		tf, ok := m.Files.(spi.TarFiles)
		if !ok {
			return nil, fault.User(fault.Internal, "err.detail.service.files_not_configured", nil, "tar files not configured")
		}
		if err := tf.StreamTar(c.Ctx, m.allowedHostRoots(c.Ctx), []string{dir}, ew); err != nil {
			return nil, err
		}
	case "host_paths":
		if len(p.Paths) == 0 {
			return nil, fault.User(fault.Invalid, "err.detail.backup.paths_required", nil, "host_paths requires at least one path")
		}
		tf, ok := m.Files.(spi.TarFiles)
		if !ok {
			return nil, fault.User(fault.Internal, "err.detail.service.files_not_configured", nil, "tar files not configured")
		}
		if err := tf.StreamTar(c.Ctx, m.allowedHostRoots(c.Ctx), p.Paths, ew); err != nil {
			return nil, err
		}
	default:
		return nil, fault.User(fault.Invalid, "err.detail.internal", nil, "unsupported backup source_kind %q", p.SourceKind)
	}
	return api.StateBackupStreamFrame{
		Bytes:  ew.total,
		SHA256: hex.EncodeToString(ew.h.Sum(nil)),
	}, nil
}

type restorePlan struct {
	SourceKind  string `json:"source_kind"`
	ServiceName string `json:"service_name,omitempty"`
}

func restoreSubject(p *api.StateRestoreStreamParams) string {
	if p.ServiceName != "" {
		return p.SourceKind + ":" + p.ServiceName
	}
	return p.SourceKind
}

// restoreStreamRecoverer settles a state.restore.stream left unfinished by a
// crash: if it reached Applied the restore finished and commits; otherwise it
// was interrupted mid-stream and is marked rolled_back for operator visibility.
var restoreStreamRecoverer = journal.Recoverer{
	Verify: func(_ context.Context, op port.Operation) (bool, journal.Change, error) {
		return op.State == string(journal.Applied), journal.Change{}, nil
	},
}

// restoreStream reads a decrypted tar stream via session.input frames and
// restores it into a docker container, systemd service dir, or whitelisted host_paths.
func (m *Module) restoreStream(c *module.Call, hw *module.HostWriteCap) (any, error) {
	p := c.Params.(*api.StateRestoreStreamParams)
	if c.Recv == nil {
		return nil, fault.User(fault.Internal, "err.detail.internal", nil, "state.restore.stream requires session input")
	}
	op, err := hw.Begin(c.Ctx, restoreSubject(p), restorePlan{
		SourceKind:  p.SourceKind,
		ServiceName: p.ServiceName,
	})
	if err != nil {
		return nil, err
	}
	if err := op.Prepared(c.Ctx); err != nil {
		return nil, op.Abort(c.Ctx, err)
	}
	pr, pw := io.Pipe()
	var totalBytes int64
	readErrCh := make(chan error, 1)
	go func() {
		defer pw.Close()
		for {
			in, err := c.Recv()
			if err != nil {
				if errors.Is(err, io.EOF) {
					readErrCh <- nil
					return
				}
				_ = pw.CloseWithError(err)
				readErrCh <- err
				return
			}
			if len(in.Data) > 0 {
				if _, werr := pw.Write(in.Data); werr != nil {
					readErrCh <- werr
					return
				}
				totalBytes += int64(len(in.Data))
			}
			if in.EOF {
				readErrCh <- nil
				return
			}
		}
	}()

	var newContainerID string
	var rerr error
	switch p.SourceKind {
	case "service_docker":
		reg, err := m.findRegistration(c.Ctx, p.ServiceName)
		if err != nil {
			rerr = err
			break
		}
		if spi.RuntimeKind(reg.Ref.Kind) != spi.RuntimeDocker {
			rerr = fault.User(fault.Unsupported, "err.detail.service.is_not_a_docker_service", map[string]string{"service": p.ServiceName}, "service %s is not a docker service", p.ServiceName)
			break
		}
		b, err := m.Backends.For(spi.RuntimeDocker)
		if err != nil {
			rerr = err
			break
		}
		ds, ok := b.(spi.DockerBackupStreamer)
		if !ok {
			rerr = fault.User(fault.Unsupported, "err.detail.internal", nil, "docker backend does not support streaming restore")
			break
		}
		var createJSON []byte
		if p.Create != nil {
			createJSON, err = json.Marshal(p.Create)
			if err != nil {
				rerr = err
				break
			}
		}
		ref := module.BackendRef(reg.Ref)
		newRef, err := ds.StreamContainerRestore(c.Ctx, &ref, p.Mounts, createJSON, pr)
		if err != nil {
			rerr = err
			break
		}
		if newRef != nil && newRef.Docker != nil {
			newContainerID = newRef.Docker.ID
		}
	case "service_systemd_dir", "host_paths":
		tf, ok := m.Files.(spi.TarFiles)
		if !ok {
			rerr = fault.User(fault.Internal, "err.detail.service.files_not_configured", nil, "tar files not configured")
			break
		}
		rerr = tf.RestoreTar(c.Ctx, m.allowedHostRoots(c.Ctx), pr)
	default:
		rerr = fault.User(fault.Invalid, "err.detail.internal", nil, "unsupported restore source_kind %q", p.SourceKind)
	}
	if rerr == nil {
		_, _ = io.Copy(io.Discard, pr)
	}
	_ = pr.CloseWithError(rerr)
	recvErr := <-readErrCh
	if rerr != nil {
		return nil, op.Abort(c.Ctx, rerr)
	}
	if recvErr != nil {
		return nil, op.Abort(c.Ctx, recvErr)
	}
	if err := op.Finish(c.Ctx); err != nil {
		return nil, err
	}
	return api.StateRestoreStreamResult{
		Bytes:          totalBytes,
		NewContainerID: newContainerID,
	}, nil
}
