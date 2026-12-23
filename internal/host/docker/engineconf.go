package docker

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/fsx"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/resilience"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// Engine configuration extensions: the whitelisted part of daemon.json.
const (
	extEngineShow    = "engine.show"
	extEnginePreview = "engine.preview"
	extEngineSet     = "engine.set"
)

// Message keys of the restart warning (the contract declares the same,
// api.ReasonEngineRestart and api.ReasonEngineRestartLive).
const (
	ReasonEngineRestart     = "reason.docker.engine_restart"
	ReasonEngineRestartLive = "reason.docker.engine_restart_live"
)

// EngineLogDrivers are the log drivers engine.set accepts (the contract
// lists the same, api.ExtEngineLogDrivers).
var EngineLogDrivers = []string{"json-file", "local", "journald"}

// Engine configuration bounds (the contract declares the same).
const (
	engineMaxLogFiles  = 100
	engineMaxTransfers = 64
	engineMaxShutdown  = 3600
	engineMaxMirrors   = 8
	engineMaxDNS       = 4
	daemonJSONLimit    = 1 << 20
)

// Reasons the engine configuration is not offered on Podman, and the
// runtime-scope extensions Podman lacks.
const NoDaemonJSON = "err.detail.docker.podman_no_daemon_json"

var PodmanRuntimeOff = map[string]spi.Text{extEngineShow: spi.Key(NoDaemonJSON), extEnginePreview: spi.Key(NoDaemonJSON), extEngineSet: spi.Key(NoDaemonJSON)}

// NoPodmanLogClear is why logs.clear is not offered on Podman.
const NoPodmanLogClear = "err.detail.docker.podman_log_clear"

// PodmanServiceOff are the service-scope extensions Podman lacks.
var PodmanServiceOff = map[string]spi.Text{extLogsClear: spi.Key(NoPodmanLogClear), extImageCheck: spi.Key(NoPodmanImageCheck)}

// NoPodmanImageCheck: Podman's compatibility API is not known to answer
// GET /distribution (not measured), so the update hint is off there.
const NoPodmanImageCheck = "err.detail.docker.podman_image_check"

// engineConfig is api.ExtEngineConfig: the whitelisted daemon.json keys.
type engineConfig struct {
	LiveRestore            bool     `json:"live_restore,omitempty"`
	LogDriver              string   `json:"log_driver,omitempty"`
	LogMaxSize             string   `json:"log_max_size,omitempty"`
	LogMaxFile             int      `json:"log_max_file,omitempty"`
	MaxConcurrentDownloads int      `json:"max_concurrent_downloads,omitempty"`
	MaxConcurrentUploads   int      `json:"max_concurrent_uploads,omitempty"`
	ShutdownTimeout        int      `json:"shutdown_timeout,omitempty"`
	RegistryMirrors        []string `json:"registry_mirrors,omitempty"`
	DNS                    []string `json:"dns,omitempty"`
	Debug                  bool     `json:"debug,omitempty"`
}

// The whitelisted top-level keys, and the log-opts keys among them.
var (
	engineKeys = []string{"live-restore", "log-driver", "max-concurrent-downloads", "max-concurrent-uploads", "shutdown-timeout",
		"registry-mirrors", "dns", "debug"}
	logOptKeys = []string{"max-size", "max-file"}
	sizeRe     = regexp.MustCompile(`^[1-9][0-9]{0,5}[kmg]$`)
)

// check validates a configuration to write.
func (c engineConfig) check() error {
	switch {
	case c.LogDriver != "" && !slices.Contains(EngineLogDrivers, c.LogDriver):
		return fault.User(fault.Invalid, "err.detail.docker.engine_log_driver", map[string]string{"driver": c.LogDriver}, "log driver %q is not one of json-file, local, journald", c.LogDriver)
	case c.LogMaxSize != "" && !sizeRe.MatchString(c.LogMaxSize):
		return fault.User(fault.Invalid, "err.detail.docker.engine_log_max_size", map[string]string{"size": c.LogMaxSize}, "log max size %q is not a size like 10m (k, m or g)", c.LogMaxSize)
	case c.LogMaxFile < 0 || c.LogMaxFile > engineMaxLogFiles:
		return fault.User(fault.Invalid, "err.detail.docker.engine_log_max_file", map[string]string{"max": fmt.Sprint(engineMaxLogFiles)}, "log max file must be 1 to %d", engineMaxLogFiles)
	case c.LogDriver == "journald" && (c.LogMaxSize != "" || c.LogMaxFile != 0):
		return fault.User(fault.Invalid, "err.detail.docker.engine_journald_size", nil, "journald keeps its own log size; max size and max file are for json-file and local")
	case c.MaxConcurrentDownloads < 0 || c.MaxConcurrentDownloads > engineMaxTransfers, c.MaxConcurrentUploads < 0 || c.MaxConcurrentUploads > engineMaxTransfers:
		return fault.User(fault.Invalid, "err.detail.docker.engine_transfers", map[string]string{"max": fmt.Sprint(engineMaxTransfers)}, "concurrent downloads and uploads must be 1 to %d", engineMaxTransfers)
	case c.ShutdownTimeout < 0 || c.ShutdownTimeout > engineMaxShutdown:
		return fault.User(fault.Invalid, "err.detail.docker.engine_shutdown_timeout", map[string]string{"max": fmt.Sprint(engineMaxShutdown)}, "shutdown timeout must be 1 to %d seconds", engineMaxShutdown)
	case len(c.RegistryMirrors) > engineMaxMirrors:
		return fault.User(fault.Invalid, "err.detail.docker.engine_mirrors", map[string]string{"max": fmt.Sprint(engineMaxMirrors)}, "at most %d registry mirrors", engineMaxMirrors)
	case len(c.DNS) > engineMaxDNS:
		return fault.User(fault.Invalid, "err.detail.docker.engine_dns", map[string]string{"max": fmt.Sprint(engineMaxDNS)}, "at most %d DNS servers", engineMaxDNS)
	}
	for _, m := range c.RegistryMirrors {
		u, err := url.Parse(m)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
			return fault.User(fault.Invalid, "err.detail.docker.engine_mirror", map[string]string{"mirror": m}, "registry mirror %q is not an http(s) address of a registry", m)
		}
	}
	for _, d := range c.DNS {
		if _, err := netip.ParseAddr(d); err != nil {
			return fault.User(fault.Invalid, "err.detail.docker.engine_dns_addr", map[string]string{"addr": d}, "DNS server %q is not an IP address", d)
		}
	}
	return nil
}

// daemonFile is the engine's configuration file as read.
type daemonFile struct {
	Exists  bool   `json:"exists"`
	Content []byte `json:"content"` // the bytes (base64 in JSON)
	Mode    uint32 `json:"mode"`
	UID     int    `json:"uid"`
	GID     int    `json:"gid"`
	keys    map[string]json.RawMessage
}

// readDaemon reads daemon.json (absent is an empty configuration); a
// file that is not one JSON object is left alone.
func (b *Backend) readDaemon() (daemonFile, error) {
	f := daemonFile{Mode: 0o644, UID: os.Geteuid(), GID: os.Getegid(), keys: map[string]json.RawMessage{}}
	raw, st, err := fsx.ReadFileAt(b.daemonJSON(), daemonJSONLimit)
	if fsx.IsNotExist(err) {
		return f, nil
	}
	if err != nil {
		return f, fault.User(fault.ServiceFailed, "err.detail.docker.reading", map[string]string{"reading": fmt.Sprint(b.daemonJSON())}, "reading %s: %v", b.daemonJSON(), err)
	}
	f.Exists, f.Content, f.Mode, f.UID, f.GID = true, raw, st.Mode&0o7777, int(st.Uid), int(st.Gid)
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &f.keys); err != nil || f.keys == nil {
			return f, fault.User(fault.SafetyCheck, "err.detail.docker.one_json_object_aircreach_leaves_alone", map[string]string{"name": fmt.Sprint(b.daemonJSON())}, "%s is not one JSON object; AirCreach leaves it alone", b.daemonJSON())
		}
	}
	return f, nil
}

// decodeKey reads one whitelisted key into v.
func decodeKey(m map[string]json.RawMessage, key string, v any) error {
	raw, ok := m[key]
	if !ok {
		return nil
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return fault.User(fault.SafetyCheck, "err.detail.docker.daemon_json_key_what_aircreach_edits", map[string]string{"key": fmt.Sprint(key)}, "daemon.json key %s is not what AirCreach edits (%v); edit the file by hand", key, err)
	}
	return nil
}

// config is the whitelisted part of the file and the names of its other
// keys (log-opts' others as log-opts.<name>).
func (f daemonFile) config() (engineConfig, []string, error) {
	var c engineConfig
	m := f.keys
	for key, v := range map[string]any{"live-restore": &c.LiveRestore, "log-driver": &c.LogDriver, "max-concurrent-downloads": &c.MaxConcurrentDownloads,
		"max-concurrent-uploads": &c.MaxConcurrentUploads, "shutdown-timeout": &c.ShutdownTimeout, "registry-mirrors": &c.RegistryMirrors,
		"dns": &c.DNS, "debug": &c.Debug} {
		if err := decodeKey(m, key, v); err != nil {
			return c, nil, err
		}
	}
	other := []string{}
	opts := map[string]json.RawMessage{}
	if err := decodeKey(m, "log-opts", &opts); err != nil {
		return c, nil, err
	}
	var file string
	if err := decodeKey(opts, "max-size", &c.LogMaxSize); err != nil {
		return c, nil, err
	}
	if err := decodeKey(opts, "max-file", &file); err != nil {
		return c, nil, err
	}
	if file != "" {
		n, err := strconv.Atoi(file)
		if err != nil {
			return c, nil, fault.User(fault.SafetyCheck, "err.detail.docker.daemon_json_log_opts_max_file", map[string]string{"maxfile": fmt.Sprint(file)}, "daemon.json log-opts max-file %q is not a number; edit the file by hand", file)
		}
		c.LogMaxFile = n
	}
	for k := range opts {
		if !slices.Contains(logOptKeys, k) {
			other = append(other, "log-opts."+k)
		}
	}
	for k := range m {
		if !slices.Contains(engineKeys, k) && k != "log-opts" {
			other = append(other, k)
		}
	}
	sort.Strings(other)
	return c, other, nil
}

// with is the file's bytes with c as its whitelisted part (every other
// key as it was).
func (f daemonFile) with(c engineConfig) ([]byte, error) {
	m := map[string]json.RawMessage{}
	for k, v := range f.keys {
		m[k] = v
	}
	set := func(key string, v any, zero bool) {
		if zero {
			delete(m, key)
			return
		}
		raw, _ := json.Marshal(v)
		m[key] = raw
	}
	set("live-restore", c.LiveRestore, !c.LiveRestore)
	set("log-driver", c.LogDriver, c.LogDriver == "")
	set("max-concurrent-downloads", c.MaxConcurrentDownloads, c.MaxConcurrentDownloads == 0)
	set("max-concurrent-uploads", c.MaxConcurrentUploads, c.MaxConcurrentUploads == 0)
	set("shutdown-timeout", c.ShutdownTimeout, c.ShutdownTimeout == 0)
	set("registry-mirrors", c.RegistryMirrors, len(c.RegistryMirrors) == 0)
	set("dns", c.DNS, len(c.DNS) == 0)
	set("debug", c.Debug, !c.Debug)
	opts := map[string]json.RawMessage{}
	if raw, ok := f.keys["log-opts"]; ok {
		_ = json.Unmarshal(raw, &opts)
	}
	setOpt := func(key, v string) {
		if v == "" {
			delete(opts, key)
			return
		}
		raw, _ := json.Marshal(v)
		opts[key] = raw
	}
	setOpt("max-size", c.LogMaxSize)
	file := ""
	if c.LogMaxFile > 0 {
		file = strconv.Itoa(c.LogMaxFile)
	}
	setOpt("max-file", file)
	if len(opts) == 0 {
		delete(m, "log-opts")
	} else {
		raw, _ := json.Marshal(opts)
		m["log-opts"] = raw
	}
	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// change is api.ExtEngineChange.
type change struct {
	Field string `json:"field"`
	From  string `json:"from"`
	To    string `json:"to"`
}

// changes lists the fields that differ (by their contract names).
func changes(old, now engineConfig) []change {
	text := func(c engineConfig) map[string]string {
		b := func(v bool) string {
			if v {
				return "true"
			}
			return ""
		}
		n := func(v int) string {
			if v == 0 {
				return ""
			}
			return strconv.Itoa(v)
		}
		l := func(v []string) string {
			raw, _ := json.Marshal(v)
			if len(v) == 0 {
				return ""
			}
			return string(raw)
		}
		return map[string]string{"live_restore": b(c.LiveRestore), "log_driver": c.LogDriver, "log_max_size": c.LogMaxSize, "log_max_file": n(c.LogMaxFile),
			"max_concurrent_downloads": n(c.MaxConcurrentDownloads), "max_concurrent_uploads": n(c.MaxConcurrentUploads),
			"shutdown_timeout": n(c.ShutdownTimeout), "registry_mirrors": l(c.RegistryMirrors), "dns": l(c.DNS), "debug": b(c.Debug)}
	}
	a, z := text(old), text(now)
	out := []change{}
	for _, f := range []string{"live_restore", "log_driver", "log_max_size", "log_max_file", "max_concurrent_downloads", "max_concurrent_uploads",
		"shutdown_timeout", "registry_mirrors", "dns", "debug"} {
		if a[f] != z[f] {
			out = append(out, change{f, a[f], z[f]})
		}
	}
	return out
}

// planned reads the file and the configuration params would make it.
func (b *Backend) planned(params []byte) (daemonFile, engineConfig, engineConfig, error) {
	var next engineConfig
	if err := decode(params, &next); err != nil {
		return daemonFile{}, next, next, err
	}
	if err := next.check(); err != nil {
		return daemonFile{}, next, next, err
	}
	f, err := b.readDaemon()
	if err != nil {
		return f, next, next, err
	}
	cur, _, err := f.config()
	return f, cur, next, err
}

// engineRead answers engine.show and engine.preview.
func (b *Backend) engineRead(name string, params []byte) ([]byte, error) {
	if name == extEngineShow {
		if err := decode(params, &struct{}{}); err != nil {
			return nil, err
		}
		f, err := b.readDaemon()
		if err != nil {
			return nil, err
		}
		c, other, err := f.config()
		if err != nil {
			return nil, err
		}
		return json.Marshal(map[string]any{"path": b.daemonJSON(), "exists": f.Exists, "config": c, "other": other})
	}
	_, cur, next, err := b.planned(params)
	if err != nil {
		return nil, err
	}
	ch := changes(cur, next)
	out := map[string]any{"changes": ch, "restart": len(ch) > 0}
	if len(ch) > 0 {
		key := ReasonEngineRestart
		if cur.LiveRestore {
			key = ReasonEngineRestartLive
		}
		out["warning"] = map[string]any{"key": key, "args": map[string]string{"unit": b.engineUnit()}}
	}
	return json.Marshal(out)
}

// engineUndoOf is the file as it is now (engine.set's undo writes it
// back and restarts the engine).
func (b *Backend) engineUndoOf(params []byte) ([]byte, error) {
	f, _, _, err := b.planned(params)
	if err != nil {
		return nil, err
	}
	return json.Marshal(f)
}

// put writes the file (data nil = remove it).
func (b *Backend) put(f daemonFile, data []byte) error {
	var err error
	if data == nil {
		err = fsx.RemoveAt(b.daemonJSON())
	} else {
		err = fsx.WriteFileAt(b.daemonJSON(), data, f.Mode, f.UID, f.GID)
	}
	if err != nil {
		return fault.User(fault.ServiceFailed, "err.detail.docker.writing", map[string]string{"writing": fmt.Sprint(b.daemonJSON())}, "writing %s: %v", b.daemonJSON(), err)
	}
	return nil
}

// restartEngine restarts the engine's unit (D-Bus) and waits until the
// engine answers again (StartSettle).
func (b *Backend) restartEngine(ctx context.Context) error {
	if _, err := b.Units.Restart(ctx, b.engineUnit()); err != nil {
		return err
	}
	return b.settle(ctx)
}

// settle waits until the engine answers (StartSettle), speaking the
// version it negotiates anew.
func (b *Backend) settle(ctx context.Context) error {
	b.api().forget()
	p := b.Settle
	if p.Attempts == 0 {
		p = StartSettle
	}
	err := resilience.Do(ctx, p, func(error) bool { return true }, func() error { return b.api().ping(ctx) })
	if err != nil {
		return fault.User(fault.ServiceFailed, "err.detail.docker.active_but_engine_answer", map[string]string{"name": fmt.Sprint(b.engineUnit())}, "%s is active but the engine does not answer: %v", b.engineUnit(), err)
	}
	return nil
}

// engineSet writes the whitelisted keys and restarts the engine; when
// the engine does not come back, the previous file is written back and
// the engine restarted again (rollback), and the write fails.
func (b *Backend) engineSet(ctx context.Context, params []byte) error {
	f, cur, next, err := b.planned(params)
	if err != nil {
		return err
	}
	if len(changes(cur, next)) == 0 {
		return nil
	}
	data, err := f.with(next)
	if err != nil {
		return err
	}
	if err := b.put(f, data); err != nil {
		return err
	}
	if err := b.restartEngine(ctx); err != nil {
		if rerr := b.restoreDaemon(ctx, f); rerr != nil {
			return fault.User(fault.ServiceFailed, "err.detail.docker.come_back_new_restoring_previous_file", map[string]string{"name": fmt.Sprint(b.engineUnit()), "new": fmt.Sprint(b.daemonJSON()), "extra": fmt.Sprint(rerr)}, "%s did not come back with the new %s (%v); restoring the previous file failed too: %v", b.engineUnit(), b.daemonJSON(), err, rerr)
		}
		return fault.User(fault.ServiceFailed, "err.detail.docker.come_back_new_previous_file_back", map[string]string{"name": fmt.Sprint(b.engineUnit()), "new": fmt.Sprint(b.daemonJSON())}, "%s did not come back with the new %s (%v); the previous file is back and the engine answers", b.engineUnit(), b.daemonJSON(), err)
	}
	return nil
}

// restoreDaemon writes f back and restarts the engine; a file already
// as f was needs only an engine that answers.
func (b *Backend) restoreDaemon(ctx context.Context, f daemonFile) error {
	now, _, err := fsx.ReadFileAt(b.daemonJSON(), daemonJSONLimit)
	same := (err == nil && f.Exists && bytes.Equal(now, f.Content)) || (fsx.IsNotExist(err) && !f.Exists)
	if same && b.api().ping(ctx) == nil {
		return nil
	}
	var data []byte
	if f.Exists {
		data = f.Content
		if data == nil {
			data = []byte{}
		}
	}
	if !same {
		if err := b.put(f, data); err != nil {
			return err
		}
	}
	return b.restartEngine(ctx)
}

// engineUndo takes engine.set back.
func (b *Backend) engineUndo(ctx context.Context, undo []byte) error {
	var f daemonFile
	if err := jsonstrict.Decode(undo, &f); err != nil {
		return err
	}
	return b.restoreDaemon(ctx, f)
}
