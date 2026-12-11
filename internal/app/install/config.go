package install

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// OpsGrant are the operations the ops group may perform on plain
// services; the daemon seeds this group grant when it creates the
// database.
var OpsGrant = []string{"service.start", "service.stop", "service.restart", "service.backup", "monitor.check"}

// ConfigPath is the daemon configuration (root:root, sealed).
const ConfigPath = "/etc/airctl/config.json"

// Config is the daemon configuration.
type Config struct {
	Root       string `json:"root"`
	OpsUser    string `json:"ops_user"`
	OpsGroup   string `json:"ops_group"`
	Bus        string `json:"bus,omitempty"` // D-Bus address; "" = system bus
	UnitDir    string `json:"unit_dir"`
	SshdConfig string `json:"sshd_config_dir"`
	SshdBinary string `json:"sshd"`
	SshUnit    string `json:"ssh_unit"`
	AptGet     string `json:"apt_get"`
	Socket     string `json:"socket"`
	// ReconcileInterval is the period of the reconcile loop in seconds
	// (0 = 60); unit signals trigger passes in between.
	ReconcileInterval int `json:"reconcile_interval_seconds,omitempty"`
	// NotifyChannels enables notification channels beyond the inbox.
	// None is implemented yet: naming one ("email") stops the daemon.
	NotifyChannels []string `json:"notify_channels,omitempty"`
	// Log configures the daemon's structured log (JSON on stderr, which
	// journald stores with the unit's fields).
	Log LogConfig `json:"log"`
}

// LogConfig is the log section.
type LogConfig struct {
	// Level is debug, info, warn or error.
	Level string `json:"level"`
}

// LogLevels are the accepted log levels.
var LogLevels = map[string]slog.Level{"debug": slog.LevelDebug, "info": slog.LevelInfo, "warn": slog.LevelWarn, "error": slog.LevelError}

// ReconcileEvery returns the reconcile period.
func (c Config) ReconcileEvery() time.Duration {
	if c.ReconcileInterval == 0 {
		return time.Minute
	}
	return time.Duration(c.ReconcileInterval) * time.Second
}

// DefaultConfig is used by admin install for a fresh configuration.
func DefaultConfig() Config {
	return Config{Root: "/aircreach", OpsUser: "ops", OpsGroup: "ops", UnitDir: "/etc/systemd/system",
		SshdConfig: "/etc/ssh/sshd_config.d", SshdBinary: "/usr/sbin/sshd", SshUnit: "ssh.service",
		AptGet: "/usr/bin/apt-get", Socket: "/run/airctl/api.sock", Log: LogConfig{Level: "info"}}
}

func (c Config) Validate() error {
	for _, p := range []string{c.Root, c.UnitDir, c.SshdConfig, c.SshdBinary, c.AptGet, c.Socket} {
		if err := validate.AbsPath(p); err != nil {
			return err
		}
	}
	if _, ok := LogLevels[c.Log.Level]; !ok {
		return fmt.Errorf("log.level %q: want debug, info, warn or error", c.Log.Level)
	}
	if c.ReconcileInterval < 0 || c.ReconcileInterval > 86400 {
		return fmt.Errorf("reconcile_interval_seconds must be 0..86400")
	}
	if err := validate.UserName(c.OpsUser, "ops_user"); err != nil {
		return err
	}
	return validate.UserName(c.OpsGroup, "ops_group")
}

// LoadConfig reads and strictly decodes the configuration.
func LoadConfig(fs port.Files, path string) (Config, error) {
	b, _, err := fs.ReadFile(path, 64<<10)
	if err != nil {
		return Config{}, fmt.Errorf("config: %w", err)
	}
	c, err := ParseConfig(b)
	if err != nil {
		return c, fmt.Errorf("config %s: %w", path, err)
	}
	return c, nil
}

func decodeStrict(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return fmt.Errorf("trailing data")
	}
	return nil
}

// ParseConfig strictly decodes a configuration over the defaults.
func ParseConfig(b []byte) (Config, error) {
	c := DefaultConfig()
	if err := decodeStrict(b, &c); err != nil {
		return c, err
	}
	return c, c.Validate()
}
