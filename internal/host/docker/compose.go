package docker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/composeyaml"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// The labels Docker Compose puts on a project's containers (its
// pkg/api/labels.go): the Engine sees only labelled containers; up,
// down and the file are Compose's.
const (
	ComposeProject     = "com.docker.compose.project"
	ComposeService     = "com.docker.compose.service"
	ComposeNumber      = "com.docker.compose.container-number"
	ComposeOneoff      = "com.docker.compose.oneoff"
	ComposeConfigHash  = "com.docker.compose.config-hash"
	ComposeWorkingDir  = "com.docker.compose.project.working_dir"
	ComposeConfigFiles = "com.docker.compose.project.config_files"
)

// Bounds of a compose project: its containers, its files and one file.
const (
	ComposeMaxMembers = 64
	ComposeMaxFiles   = 8
	ComposeMaxFile    = 1 << 20
)

// The compose extensions (service scope, on a compose project service).
const (
	extComposeShow    = "compose.show"
	extComposeFiles   = "compose.files"
	extComposeWrite   = "compose.write"
	extComposeRebuild = "compose.rebuild"
	extComposePull    = "compose.pull"
	extComposeUp      = "compose.up"
	extComposeDown    = "compose.down"
)

// ComposeExtensions are the extensions of a compose project service;
// ObjectExtensions those of a single container.
var ComposeExtensions = []string{extComposeShow, extComposeFiles, extComposeWrite, extComposeRebuild, extComposePull, extComposeUp, extComposeDown}

// Reasons a compose capability is not offered.
const (
	NotProject   = "err.detail.docker.not_project"
	NotOneObject = "err.detail.docker.not_one_object"
	NoProject    = "err.detail.docker.project_missing"
	NoPolicy     = "err.detail.docker.compose_no_policy"
)

// isProject reports a compose project reference.
func isProject(r *spi.Ref) bool {
	return r != nil && r.Kind == spi.RuntimeDocker && r.Docker != nil && r.Docker.Project != ""
}

// composeRef is the project of a compose extension's reference.
func composeRef(r *spi.Ref) (string, error) {
	if !isProject(r) {
		return "", fault.User(fault.Unsupported, "err.detail.docker.compose_not_project", nil, "%s", NotProject)
	}
	return projectOf(*r)
}

// projectOf is the project a reference names.
func projectOf(r spi.Ref) (string, error) {
	if !isProject(&r) || validate.ComposeProject(r.Docker.Project) != nil {
		return "", fault.User(fault.Invalid, "err.detail.docker.not_a_compose_project_reference", nil, "not a compose project reference")
	}
	return r.Docker.Project, nil
}

// listed is a row of GET /containers/json.
type listed struct {
	ID      string `json:"Id"`
	Names   []string
	Image   string
	State   string
	Status  string // "Exited (0) 3 hours ago"
	Created int64
	Labels  map[string]string
	Mounts  []struct{ Type, Source string }
}

func (l listed) name() string {
	if len(l.Names) == 0 {
		return ""
	}
	return strings.TrimPrefix(l.Names[0], "/")
}

// candidateOf is what discovery reads of a listed container (the
// restart policy and auto removal come from its inspect).
func candidateOf(c listed) *spi.DockerCandidate {
	dc := &spi.DockerCandidate{Project: c.Labels[ComposeProject], Image: c.Image, Status: c.State, Created: c.Created,
		Oneoff: c.Labels[ComposeOneoff] == "True", Labels: spi.PickLabels(c.Labels), ConfigFiles: []string{}, Binds: []string{}}
	if dc.Project != "" {
		if wd := c.Labels[ComposeWorkingDir]; filepath.IsAbs(wd) && filepath.Clean(wd) == wd {
			dc.WorkingDir = wd
		}
		dc.ConfigFiles = configFiles(c.Labels)
	}
	for _, m := range c.Mounts {
		if m.Type == "bind" && filepath.IsAbs(m.Source) && filepath.Clean(m.Source) == m.Source {
			dc.Binds = append(dc.Binds, m.Source)
		}
	}
	return dc
}

func (b *Backend) listAll(ctx context.Context) ([]listed, error) {
	var list []listed
	return list, b.api().get(ctx, "/containers/json?all=1", 16<<20, &list)
}

// member is a container of a project, inspected.
type member struct {
	service string
	number  int
	a       inspectAnswer
}

// members are the project's containers (one-off runs left out), by
// service and container number.
func (b *Backend) members(ctx context.Context, project string) ([]member, error) {
	list, err := b.listAll(ctx)
	if err != nil {
		return nil, err
	}
	var out []member
	for _, l := range list {
		if l.Labels[ComposeProject] != project || l.Labels[ComposeOneoff] == "True" {
			continue
		}
		if len(out) == ComposeMaxMembers {
			return nil, fault.User(fault.SafetyCheck, "err.detail.docker.compose_project_has_more_than_containers", map[string]string{"project": fmt.Sprint(project), "value": fmt.Sprint(ComposeMaxMembers)}, "compose project %s has more than %d containers", project, ComposeMaxMembers)
		}
		a, err := b.inspect(ctx, l.ID)
		if errors.Is(err, fault.NotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		n, _ := strconv.Atoi(l.Labels[ComposeNumber])
		out = append(out, member{service: l.Labels[ComposeService], number: n, a: a})
	}
	slices.SortFunc(out, func(x, y member) int {
		if c := strings.Compare(x.service, y.service); c != 0 {
			return c
		}
		return x.number - y.number
	})
	return out, nil
}

// composeNative is the project as the SPI reports it.
func composeNative(project string, ms []member) *spi.ComposeNative {
	n := &spi.ComposeNative{Project: project, Members: []spi.ComposeMember{}, ConfigFiles: []string{}}
	for _, m := range ms {
		d := native(m.a)
		if n.WorkingDir == "" {
			n.WorkingDir = d.Labels[ComposeWorkingDir]
			n.ConfigFiles = configFiles(d.Labels)
		}
		n.Members = append(n.Members, spi.ComposeMember{Component: m.service, Name: d.Name, ID: d.ID, Status: d.Status,
			Health: d.Health, ExitCode: d.ExitCode, RestartCount: d.RestartCount, Image: d.Image, ConfigHash: d.Labels[ComposeConfigHash],
			PID: d.PID, Ports: d.Ports, Mounts: d.Mounts})
	}
	return n
}

// isForbiddenHostPath delegates to composeyaml.IsForbiddenHostPath so there is
// a single source of truth for forbidden host bind paths.
func isForbiddenHostPath(p string) bool {
	return !filepath.IsAbs(p) || filepath.Clean(p) != p || composeyaml.IsForbiddenHostPath(p)
}

// configFiles are the files a project was brought up from (safe absolute
// paths only, at most ComposeMaxFiles).
func configFiles(labels map[string]string) []string {
	out := []string{}
	for _, f := range strings.Split(labels[ComposeConfigFiles], ",") {
		f = strings.TrimSpace(f)
		if !isForbiddenHostPath(f) && len(out) < ComposeMaxFiles {
			out = append(out, f)
		}
	}
	return out
}

// observeProject: present while a container carries the label.
func (b *Backend) observeProject(ctx context.Context, project string) (spi.Observation, error) {
	ms, err := b.members(ctx, project)
	if err != nil || len(ms) == 0 {
		return spi.Observation{}, err
	}
	return spi.Observation{Present: true, Native: spi.Native{Compose: composeNative(project, ms)}}, nil
}

// describeProject: start while a member is not running, stop while one
// runs, restart with any; no enable, disable or reload; logs while it
// exists, stats while one runs; the compose extensions, not the
// container ones.
func (b *Backend) describeProject(o spi.Observation) spi.Capabilities {
	yes := spi.Support{OK: true}
	no := func(key string) spi.Support { return spi.Support{Reason: spi.Key(key)} }
	c := spi.Capabilities{Ops: map[spi.Action]spi.Support{spi.ActReload: no(NoReload), spi.ActEnable: no(NoPolicy), spi.ActDisable: no(NoPolicy)},
		Read: map[string]spi.Support{spi.ReadLogs: yes, spi.ReadLogsFollow: yes, spi.ReadStats: yes}, Ext: map[string]spi.Support{}}
	for _, e := range ObjectExtensions {
		c.Ext[e] = no(NotOneObject)
	}
	c.Ext[extCreate] = no(NotOneObject)
	n := o.Native.Compose
	if !o.Present || n == nil {
		for a := range actStatuses {
			c.Ops[a] = no(NoProject)
		}
		for k := range c.Read {
			c.Read[k] = no(NoProject)
		}
		for _, e := range ComposeExtensions {
			c.Ext[e] = no(NoProject)
		}
		return c
	}
	running := 0
	for _, m := range n.Members {
		if m.Status == "running" {
			running++
		}
	}
	c.Ops[spi.ActStart], c.Ops[spi.ActStop], c.Ops[spi.ActRestart] = yes, yes, yes
	if running == len(n.Members) {
		c.Ops[spi.ActStart] = no("err.detail.docker.project_all_running")
	}
	if running == 0 {
		c.Ops[spi.ActStop] = no("err.detail.docker.project_none_running")
		c.Read[spi.ReadStats] = no("err.detail.docker.project_none_running")
	}
	for _, e := range ComposeExtensions {
		c.Ext[e] = yes
	}
	if len(n.ConfigFiles) == 0 {
		c.Ext[extComposeFiles] = no("err.detail.docker.project_no_compose_file")
		c.Ext[extComposeWrite] = c.Ext[extComposeFiles]
	}
	if b.api().currentFlavor() == FlavorPodman {
		for name, why := range PodmanComposeOff {
			c.Ext[name] = spi.Support{Reason: why}
		}
	}
	return c
}

// PodmanComposeOff are the compose writes podman does not get: its
// compose tools label projects their own way (read-only there).
var PodmanComposeOff = map[string]spi.Text{
	extComposeWrite:   spi.Key("err.detail.docker.podman_compose_readonly"),
	extComposeRebuild: spi.Key("err.detail.docker.podman_compose_readonly"),
	extComposePull:    spi.Key("err.detail.docker.podman_compose_readonly"),
	extComposeUp:      spi.Key("err.detail.docker.podman_compose_readonly"),
	extComposeDown:    spi.Key("err.detail.docker.podman_compose_readonly"),
}

// actProject starts the members that do not run (by service), stops
// the running ones (the other way round) or restarts them all.
func (b *Backend) actProject(ctx context.Context, project string, a spi.Action) error {
	switch a {
	case spi.ActEnable, spi.ActDisable:
		return fault.User(fault.Unsupported, "err.detail.docker.compose_no_policy", nil, "%s", NoPolicy)
	case spi.ActStart, spi.ActStop, spi.ActRestart:
	default:
		return fault.User(fault.Unsupported, "err.detail.docker.container_no_reload", nil, "%s", NoReload)
	}
	ms, err := b.members(ctx, project)
	if err != nil {
		return err
	}
	if len(ms) == 0 {
		return fault.User(fault.NotFound, "err.detail.docker.project_missing", map[string]string{"project": project}, "compose project %s: %s", project, NoProject)
	}
	if a == spi.ActStop {
		slices.Reverse(ms)
	}
	for _, m := range ms {
		st := m.a.State.Status
		if (a == spi.ActStart && st == "running") || (a == spi.ActStop && !slices.Contains(actStatuses[spi.ActStop], st)) {
			continue
		}
		if err := b.api().post(ctx, idPath(m.a.ID, "/"+string(a))); err != nil {
			return fmt.Errorf("%s of compose project %s: %w", strings.TrimPrefix(m.a.Name, "/"), project, err)
		}
	}
	return nil
}

// statsProject sums the samples of the running members.
func (b *Backend) statsProject(ctx context.Context, project string) (spi.Sample, error) {
	ms, err := b.members(ctx, project)
	if err != nil {
		return spi.Sample{}, err
	}
	sum := spi.Sample{IORead: -1, IOWrite: -1, NetRx: -1, NetTx: -1, CPURate: -1, At: b.Clock.Now().Unix()}
	running := 0
	add := func(dst *int64, v int64) {
		if v < 0 {
			return
		}
		if *dst < 0 {
			*dst = 0
		}
		*dst += v
	}
	for _, m := range ms {
		if m.a.State.Status != "running" {
			continue
		}
		s, err := b.Stats(ctx, spi.Ref{Kind: spi.RuntimeDocker, Docker: &spi.DockerRef{Name: strings.TrimPrefix(m.a.Name, "/"), ID: m.a.ID}})
		if errors.Is(err, fault.Unsupported) {
			continue
		}
		if err != nil {
			return spi.Sample{}, err
		}
		running++
		sum.CPUNanos += s.CPUNanos
		sum.MemBytes += s.MemBytes
		sum.MemLimit += s.MemLimit
		sum.Pids += s.Pids
		add(&sum.IORead, s.IORead)
		add(&sum.IOWrite, s.IOWrite)
		add(&sum.NetRx, s.NetRx)
		add(&sum.NetTx, s.NetTx)
	}
	if running == 0 {
		return spi.Sample{}, fault.User(fault.Unsupported, "err.detail.docker.no_container_of_compose_project_runs", map[string]string{"project": fmt.Sprint(project)}, "no container of compose project %s runs", project)
	}
	return sum, nil
}

// logsProject merges the members' logs by time, each line prefixed with
// its container's name; the cursor is the one of the last line delivered
// (all members follow from it).
func (b *Backend) logsProject(ctx context.Context, project string, q spi.LogQuery) (spi.LogChunk, error) {
	ms, err := b.members(ctx, project)
	if err != nil {
		return spi.LogChunk{}, err
	}
	if len(ms) == 0 {
		return spi.LogChunk{}, fault.User(fault.NotFound, "err.detail.docker.project_missing", map[string]string{"project": project}, "compose project %s: %s", project, NoProject)
	}
	var from cursor
	if q.Cursor != "" {
		if from, err = parseCursor(q.Cursor); err != nil {
			return spi.LogChunk{}, err
		}
	}
	type line struct {
		at   int64
		text string
		i    int
	}
	var all []line
	cut := false
	for i, m := range ms {
		got, c, err := b.stamped(ctx, m.a, from, q)
		if err != nil {
			return spi.LogChunk{}, err
		}
		cut = cut || c
		prefix := strings.TrimPrefix(m.a.Name, "/") + " | "
		for _, s := range got {
			all = append(all, line{s.at, prefix + s.text, i})
		}
	}
	sort.SliceStable(all, func(x, y int) bool { return all[x].at < all[y].at })
	if q.Cursor == "" && q.Since == 0 && len(all) > q.Tail && q.Tail > 0 {
		all = all[len(all)-q.Tail:]
	}
	out := spi.LogChunk{Lines: []spi.LogLine{}}
	last, size := from, 0
	for _, l := range all {
		size += len(l.text)
		if len(out.Lines) == q.MaxLines || size > q.MaxBytes {
			out.Cut = true
			break
		}
		out.Lines = append(out.Lines, spi.LogLine{At: l.at / 1e9, Text: l.text})
		if l.at == last.at {
			last.count++
		} else {
			last = cursor{l.at, 1}
		}
	}
	out.Cut = out.Cut || cut
	if last.at > 0 {
		out.Cursor = last.String()
	}
	return out, nil
}

// composeFile is one of a project's files as read.
type composeFile struct {
	Path   string `json:"path"`
	Text   string `json:"text"`
	SHA256 string `json:"sha256"`
}

// composeFilesResult answers compose.files (api.ExtComposeFilesResult).
type composeFilesResult struct {
	Project    string        `json:"project"`
	WorkingDir string        `json:"working_dir"`
	Files      []composeFile `json:"files"`
	Missing    []string      `json:"missing"`
}

// composeShowResult answers compose.show (api.ExtComposeShowResult).
type composeShowResult struct {
	Project     string          `json:"project"`
	WorkingDir  string          `json:"working_dir"`
	ConfigFiles []string        `json:"config_files"`
	Members     []composeMember `json:"members"`
}

type composeMember struct {
	Service    string `json:"service"`
	Container  string `json:"container"`
	ID         string `json:"id"`
	Status     string `json:"status"`
	Health     string `json:"health,omitempty"`
	Image      string `json:"image"`
	ConfigHash string `json:"config_hash,omitempty"`
}

// composeRead answers compose.show and compose.files: a file is read
// without following symlinks, at most ComposeMaxFile bytes; one that is
// gone is listed as missing.
func (b *Backend) composeRead(ctx context.Context, project, name string) ([]byte, error) {
	ms, err := b.members(ctx, project)
	if err != nil {
		return nil, err
	}
	if len(ms) == 0 {
		return nil, fault.User(fault.NotFound, "err.detail.docker.project_missing", map[string]string{"project": project}, "compose project %s: %s", project, NoProject)
	}
	n := composeNative(project, ms)
	if name == extComposeShow {
		out := composeShowResult{Project: project, WorkingDir: n.WorkingDir, ConfigFiles: n.ConfigFiles, Members: []composeMember{}}
		for _, m := range n.Members {
			out.Members = append(out.Members, composeMember{m.Component, m.Name, m.ID, m.Status, m.Health, m.Image, m.ConfigHash})
		}
		return json.Marshal(out)
	}
	if b.Files == nil {
		return nil, fault.User(fault.SafetyCheck, "err.detail.docker.compose_file_access_requires_spi_files", nil, "compose file access requires spi.Files")
	}
	out := composeFilesResult{Project: project, WorkingDir: n.WorkingDir, Files: []composeFile{}, Missing: []string{}}
	for _, f := range n.ConfigFiles {
		raw, _, err := b.Files.ReadFile(f, ComposeMaxFile)
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, fault.NotFound) {
			out.Missing = append(out.Missing, f)
			continue
		}
		if err != nil {
			return nil, fault.User(fault.SafetyCheck, "err.detail.docker.compose_file", map[string]string{"file": fmt.Sprint(f)}, "compose file %s: %v", f, err)
		}
		out.Files = append(out.Files, composeFile{Path: f, Text: string(raw), SHA256: sha256hex.Sum(raw)})
	}
	return json.Marshal(out)
}

// composeWrite is compose.write's params: one of the project's files
// and its new text (the service's name rides along).
type composeWrite struct {
	Name string `json:"name"`
	Path string `json:"path"`
	Text string `json:"text"`
}

// composeUndo is a file as it was before compose.write.
type composeUndo struct {
	Path    string `json:"path"`
	Exists  bool   `json:"exists"`
	Content []byte `json:"content"`
	Mode    uint32 `json:"mode"`
	UID     int    `json:"uid"`
	GID     int    `json:"gid"`
}

// composeTarget checks compose.write's params: the path is one of the
// project's files now, the text a bounded UTF-8 text.
func (b *Backend) composeTarget(ctx context.Context, project string, params []byte) (composeWrite, error) {
	var p composeWrite
	if err := decode(params, &p); err != nil {
		return p, err
	}
	if b.Files == nil {
		return p, fault.User(fault.SafetyCheck, "err.detail.docker.compose_file_access_requires_spi_files", nil, "compose file access requires spi.Files")
	}
	if len(p.Text) == 0 || len(p.Text) > ComposeMaxFile || bytes.IndexByte([]byte(p.Text), 0) >= 0 || !utf8.ValidString(p.Text) {
		return p, fault.User(fault.Invalid, "err.detail.docker.compose_file_1_byte_bytes_utf", map[string]string{"value": fmt.Sprint(ComposeMaxFile)}, "a compose file is 1 byte to %d bytes of UTF-8 text", ComposeMaxFile)
	}
	ms, err := b.members(ctx, project)
	if err != nil {
		return p, err
	}
	if len(ms) == 0 {
		return p, fault.User(fault.NotFound, "err.detail.docker.project_missing", map[string]string{"project": project}, "compose project %s: %s", project, NoProject)
	}
	if !slices.Contains(composeNative(project, ms).ConfigFiles, p.Path) {
		return p, fault.User(fault.Invalid, "err.detail.docker.file_compose_project", map[string]string{"name": fmt.Sprint(p.Path), "project": fmt.Sprint(project)}, "%s is not a file of compose project %s", p.Path, project)
	}
	if isForbiddenHostPath(p.Path) {
		return p, fault.User(fault.SafetyCheck, "err.detail.docker.compose_file_is_outside_allowed_roots", map[string]string{"file": fmt.Sprint(p.Path)}, "compose file %s is outside allowed roots", p.Path)
	}
	if err := composeyaml.Validate(p.Text); err != nil {
		return p, err
	}
	return p, nil
}

// composeUndoOf reads the file compose.write replaces.
func (b *Backend) composeUndoOf(ctx context.Context, project string, params []byte) ([]byte, error) {
	p, err := b.composeTarget(ctx, project, params)
	if err != nil {
		return nil, err
	}
	u := composeUndo{Path: p.Path, Mode: 0o644, UID: os.Geteuid(), GID: os.Getegid()}
	raw, st, err := b.Files.ReadFile(p.Path, ComposeMaxFile)
	switch {
	case errors.Is(err, os.ErrNotExist) || errors.Is(err, fault.NotFound):
	case err != nil:
		return nil, fault.User(fault.SafetyCheck, "err.detail.docker.compose_file", map[string]string{"file": fmt.Sprint(p.Path)}, "compose file %s: %v", p.Path, err)
	default:
		u.Exists, u.Content, u.Mode, u.UID, u.GID = true, raw, st.Mode&0o7777, int(st.UID), int(st.GID)
	}
	return json.Marshal(u)
}

// composeAct writes the file (its owner and mode kept).
func (b *Backend) composeAct(ctx context.Context, project string, params []byte) error {
	p, err := b.composeTarget(ctx, project, params)
	if err != nil {
		return err
	}
	mode, uid, gid := uint32(0o644), os.Geteuid(), os.Getegid()
	if _, st, err := b.Files.ReadFile(p.Path, ComposeMaxFile); err == nil {
		mode, uid, gid = st.Mode&0o7777, int(st.UID), int(st.GID)
	}
	if err := b.Files.WriteFile(p.Path, []byte(p.Text), mode, uid, gid); err != nil {
		return fault.User(fault.ServiceFailed, "err.detail.docker.writing", map[string]string{"writing": fmt.Sprint(p.Path)}, "writing %s: %v", p.Path, err)
	}
	return nil
}

// composeUndoWrite puts the file back as it was.
func (b *Backend) composeUndoWrite(undo []byte) error {
	var u composeUndo
	if err := jsonstrict.Decode(undo, &u); err != nil {
		return err
	}
	if b.Files == nil {
		return fault.User(fault.SafetyCheck, "err.detail.docker.compose_file_access_requires_spi_files", nil, "compose file access requires spi.Files")
	}
	if isForbiddenHostPath(u.Path) {
		return fault.User(fault.SafetyCheck, "err.detail.docker.compose_file_is_outside_allowed_roots", map[string]string{"file": fmt.Sprint(u.Path)}, "compose file %s is outside allowed roots", u.Path)
	}
	var err error
	if !u.Exists {
		err = b.Files.Remove(u.Path)
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, fault.NotFound) {
			err = nil
		}
	} else {
		data := u.Content
		if data == nil {
			data = []byte{}
		}
		err = b.Files.WriteFile(u.Path, data, u.Mode, u.UID, u.GID)
	}
	if err != nil {
		return fault.User(fault.ServiceFailed, "err.detail.docker.restoring", map[string]string{"restoring": fmt.Sprint(u.Path)}, "restoring %s: %v", u.Path, err)
	}
	return nil
}

// composeDone: the file holds the text.
func (b *Backend) composeDone(params []byte) (bool, error) {
	var p composeWrite
	if err := decode(params, &p); err != nil {
		return false, err
	}
	if b.Files == nil || isForbiddenHostPath(p.Path) {
		return false, nil
	}
	raw, _, err := b.Files.ReadFile(p.Path, ComposeMaxFile)
	if err != nil {
		return false, nil
	}
	return string(raw) == p.Text, nil
}

// composeRebuild recreates every member from its own configuration
// (recreate: the image as named, pulled when the engine lacks it), one
// after the other; a member that fails is restored by recreate itself
// and the rebuild stops there (the members before it stay rebuilt:
// final, like recreate).
func (b *Backend) composeRebuild(ctx context.Context, project string) error {
	ms, err := b.members(ctx, project)
	if err != nil {
		return err
	}
	if len(ms) == 0 {
		return fault.User(fault.NotFound, "err.detail.docker.project_missing", map[string]string{"project": project}, "compose project %s: %s", project, NoProject)
	}
	var rebuilt []string
	for _, m := range ms {
		name := strings.TrimPrefix(m.a.Name, "/")
		if _, err := b.recreate(ctx, spi.DockerRef{Name: name, ID: m.a.ID}, ""); err != nil {
			return fmt.Errorf("rebuilding %s of compose project %s (rebuilt before it: %s; %s is as it was): %w", name, project, orNone(rebuilt), name, err)
		}
		rebuilt = append(rebuilt, name)
	}
	return nil
}

func (b *Backend) composePull(ctx context.Context, project string) error {
	ms, err := b.members(ctx, project)
	if err != nil {
		return err
	}
	if len(ms) == 0 {
		return fault.User(fault.NotFound, "err.detail.docker.project_missing", map[string]string{"project": project}, "compose project %s: %s", project, NoProject)
	}
	seen := map[string]struct{}{}
	for _, m := range ms {
		img := strings.TrimSpace(m.a.Config.Image)
		if img == "" {
			continue
		}
		if _, ok := seen[img]; ok {
			continue
		}
		seen[img] = struct{}{}
		raw, _ := json.Marshal(struct {
			Image string `json:"image"`
		}{Image: img})
		if err := b.ExtLong(ctx, extImagePull, raw, nil, nil); err != nil {
			return err
		}
	}
	return nil
}

func (b *Backend) composeUp(ctx context.Context, project string) error {
	return b.actProject(ctx, project, spi.ActStart)
}

func (b *Backend) composeDown(ctx context.Context, project string) error {
	return b.actProject(ctx, project, spi.ActStop)
}

func orNone(names []string) string {
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ", ")
}

// rebuilt: no member has a container a recreate left behind (its
// temporary names): the rebuild ran to its end or restored itself.
func (b *Backend) rebuilt(ctx context.Context, project string) (bool, error) {
	ms, err := b.members(ctx, project)
	if err != nil {
		return false, err
	}
	for _, m := range ms {
		name := strings.TrimPrefix(m.a.Name, "/")
		for _, n := range []string{name + newSuffix, name + oldSuffix} {
			if err := b.free(ctx, n); err != nil {
				return false, nil
			}
		}
	}
	return true, nil
}
