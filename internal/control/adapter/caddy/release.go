package caddy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/bounded"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/fsx"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

// Release is one pinned build of the gateway program: its version and,
// per platform ("linux/amd64"), the SHA-512 of the release archive and
// the SHA-256 of the program inside it. Nothing that does not match both
// is ever installed.
type Release struct {
	Version string
	Assets  map[string]Asset
}

// Asset is one platform's archive of a Release.
type Asset struct {
	ArchiveSHA512 string
	ProgramSHA256 string
}

// Pinned is the build of the gateway program this release of AirCreach
// installs (admin install): the upstream archives' SHA-512 as published in
// caddy_<version>_checksums.txt and the SHA-256 of the program they hold.
var Pinned = Release{Version: "2.11.9", Assets: map[string]Asset{
	"linux/amd64": {
		ArchiveSHA512: "0e85544340290a16ce4bfb76fe7d65e9de1bf3a6e67f5ccfff30b30d27ea4c73e078077b7bf3e58ae60b6b12e44327705287059c775bca5782e8ee85ea7edd75",
		ProgramSHA256: "a563843e11cbce39c557bd429ebb787d56f49d51d9bbb3292cd9b36b37a60cdf",
	},
	"linux/arm64": {
		ArchiveSHA512: "9e5e76d7888542924de2c25353ae87c5f77e2a22c5b1198633cae13688922282e05383d142599205c88d8d80eee5e967d291214d7abce4835329a191b20dd6e0",
		ProgramSHA256: "762d7763ed8e303d50bf11fb0274627266907ea8c170720d7d9a6fd0b9bf5c65",
	},
}}

// Size limits of a download.
const (
	maxArchive = 256 << 20
	maxProgram = 256 << 20
)

// ArchiveName is the release archive of platform ("linux/arm64" →
// caddy_2.11.9_linux_arm64.tar.gz).
func (r Release) ArchiveName(platform string) string {
	return "caddy_" + r.Version + "_" + strings.ReplaceAll(platform, "/", "_") + ".tar.gz"
}

// OfficialSource is where the upstream project publishes the archives of r.
func (r Release) OfficialSource() string {
	return "https://github.com/caddyserver/caddy/releases/download/v" + r.Version
}

// ProgramInstaller puts the pinned gateway program in place: it fetches
// the platform's archive from Source (an https URL or a local directory
// holding the archive under its upstream name; "" = the official
// release), checks the archive's SHA-512 and the program's SHA-256
// against the Release and installs the program atomically (a temporary
// file in the same directory, fsync, rename): a running gateway sees one
// whole file replaced and hands over to it.
type ProgramInstaller struct {
	Release  Release
	Platform string
	Source   string
	// Client fetches an https Source (nil: http.DefaultClient).
	Client *http.Client
	// UID and GID own the program and the directories made for it (-1:
	// unchanged, for tests).
	UID, GID int
}

// ProgramState is what Ensure found or did.
type ProgramState struct {
	Path      string
	Version   string
	SHA256    string
	Installed bool   // false: the pinned build was already in place
	Source    string // where the archive came from (Installed only)
}

// Ensure makes program the pinned build for p.Platform: kept when its
// content is already that build, else fetched, verified and installed.
func (p ProgramInstaller) Ensure(ctx context.Context, program string) (ProgramState, error) {
	st := ProgramState{Path: program, Version: p.Release.Version}
	a, ok := p.Release.Assets[p.Platform]
	if !ok {
		return st, fault.User(fault.Unsupported, "err.detail.gateway.aircreach_gateway_build_supported_linux_amd64", map[string]string{"value": fmt.Sprint(p.Platform)}, "the AirCreach gateway has no build for %s (supported: linux/amd64, linux/arm64)", p.Platform)
	}
	st.SHA256 = a.ProgramSHA256
	if !path.IsAbs(program) || path.Clean(program) != program || program == "/" {
		return st, fault.User(fault.Invalid, "err.detail.gateway.gateway_program_want_absolute_clean_path", map[string]string{"program": fmt.Sprint(program)}, "gateway program %q: want an absolute clean path", program)
	}
	if cur, _, err := fsx.ReadFileAt(program, maxProgram); err == nil && sha256hex.Sum(cur) == a.ProgramSHA256 {
		return st, nil
	} else if err != nil && !fsx.IsNotExist(err) {
		return st, fmt.Errorf("gateway program %s: %w", program, err)
	}
	archive, from, err := p.fetch(ctx)
	if err != nil {
		return st, err
	}
	if got := sum512(archive); got != a.ArchiveSHA512 {
		return st, fault.User(fault.SafetyCheck, "err.detail.gateway.gateway_archive_sha_512_want_refusing", map[string]string{"archive": fmt.Sprint(from), "digest": got, "want": fmt.Sprint(a.ArchiveSHA512)}, "gateway archive %s: SHA-512 %s, want %s (refusing to install)", from, got, a.ArchiveSHA512)
	}
	bin, err := extract(archive)
	if err != nil {
		return st, fmt.Errorf("gateway archive %s: %w", from, err)
	}
	if got := sha256hex.Sum(bin); got != a.ProgramSHA256 {
		return st, fault.User(fault.SafetyCheck, "err.detail.gateway.gateway_program_sha_256_want_refusing", map[string]string{"path": fmt.Sprint(from), "digest": got, "want": fmt.Sprint(a.ProgramSHA256)}, "gateway program in %s: SHA-256 %s, want %s (refusing to install)", from, got, a.ProgramSHA256)
	}
	dir, err := p.ensureDir(path.Dir(program))
	if err != nil {
		return st, err
	}
	defer dir.Close()
	if err := dir.WriteFile(path.Base(program), bin, 0o755, p.UID, p.GID); err != nil {
		return st, fmt.Errorf("install the gateway program %s: %w", program, err)
	}
	st.Installed, st.Source = true, from
	return st, nil
}

// fetch reads the platform's archive from the source.
func (p ProgramInstaller) fetch(ctx context.Context) ([]byte, string, error) {
	name := p.Release.ArchiveName(p.Platform)
	src := p.Source
	if src == "" {
		src = p.Release.OfficialSource()
	}
	if strings.HasPrefix(src, "/") {
		f := path.Join(path.Clean(src), name)
		b, _, err := fsx.ReadFileAt(f, maxArchive)
		if err != nil {
			return nil, f, fmt.Errorf("gateway archive %s: %w", f, err)
		}
		return b, f, nil
	}
	u, err := url.Parse(src)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, src, fault.User(fault.Invalid, "err.detail.gateway.gateway_source_want_https_url_absolute", map[string]string{"source": fmt.Sprint(src)}, "gateway source %q: want an https URL or an absolute directory", src)
	}
	u = u.JoinPath(name)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, u.String(), err
	}
	c := p.Client
	if c == nil {
		c = http.DefaultClient
	}
	res, err := c.Do(req)
	if err != nil {
		return nil, u.String(), fmt.Errorf("download the gateway program: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, u.String(), fmt.Errorf("download the gateway program: %s answered %s", u, res.Status)
	}
	b, err := bounded.ReadAll(res.Body, maxArchive)
	if errors.Is(err, bounded.ErrLimitExceeded) {
		return nil, u.String(), fmt.Errorf("download the gateway program: %s is larger than %d bytes", u, maxArchive)
	}
	if err != nil {
		return nil, u.String(), fmt.Errorf("download the gateway program: %w", err)
	}
	return b, u.String(), nil
}

// extract returns the program of a release archive: the regular file
// named caddy at the archive's top.
func extract(archive []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("no program in the archive")
		}
		if err != nil {
			return nil, err
		}
		if path.Clean(h.Name) != "caddy" {
			continue
		}
		if h.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("the program in the archive is not a regular file")
		}
		if h.Size > maxProgram {
			return nil, fmt.Errorf("the program in the archive is larger than %d bytes", maxProgram)
		}
		return bounded.ReadAll(tr, maxProgram)
	}
}

// ensureDir opens dir, making the directories of its path that are
// missing (0755, owned by p.UID:p.GID). Existing directories keep their
// owner and mode; dir itself must then be the owner's and writable by no
// one else.
func (p ProgramInstaller) ensureDir(dir string) (*fsx.Dir, error) {
	d, err := fsx.OpenDir("/")
	if err != nil {
		return nil, err
	}
	for _, name := range strings.Split(strings.TrimPrefix(dir, "/"), "/") {
		if name == "" {
			continue
		}
		var next *fsx.Dir
		if _, err := d.Lstat(name); fsx.IsNotExist(err) {
			next, _, err = d.EnsureDir(name, 0o755, p.UID, p.GID)
			if err != nil {
				d.Close()
				return nil, fmt.Errorf("make %s: %w", dir, err)
			}
		} else if err != nil {
			d.Close()
			return nil, err
		} else if next, err = d.OpenDir(name); err != nil {
			d.Close()
			return nil, err
		}
		d.Close()
		d = next
	}
	st, err := d.Stat()
	if err != nil {
		d.Close()
		return nil, err
	}
	if st.Mode&0o022 != 0 || (p.UID >= 0 && int(st.Uid) != p.UID) {
		d.Close()
		return nil, fault.User(fault.SafetyCheck, "err.detail.gateway.gateway_program_directory_owned_uid_mode", map[string]string{"directory": fmt.Sprint(dir), "uid": fmt.Sprint(st.Uid), "mode": fmt.Sprint(st.Mode & 0o7777), "want": fmt.Sprint(p.UID)}, "gateway program directory %s: owned by uid %d with mode %o (want uid %d, not group- or world-writable)", dir, st.Uid, st.Mode&0o7777, p.UID)
	}
	return d, nil
}

// sum512 is the hex SHA-512 of b (the digest the upstream checksums list).
func sum512(b []byte) string {
	s := sha512.Sum512(b)
	return hex.EncodeToString(s[:])
}
