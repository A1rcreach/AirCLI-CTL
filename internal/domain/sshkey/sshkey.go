// Package sshkey parses OpenSSH public keys and edits authorized_keys
// content. Pure: callers do all file I/O.
package sshkey

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"sort"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
)

// Key statuses in airctl's records.
const (
	StatusActive   = "active"
	StatusDisabled = "disabled"
	StatusRevoked  = "revoked"
)

// AddedBy values.
const (
	AddedByAirctl   = "airctl"
	AddedByImported = "imported"
)

// DisabledPrefix marks a key line airctl disabled (kept for re-enable).
const DisabledPrefix = "# airctl-disabled "

var keyTypes = map[string]bool{
	"ssh-ed25519": true, "ssh-rsa": true,
	"ecdsa-sha2-nistp256": true, "ecdsa-sha2-nistp384": true, "ecdsa-sha2-nistp521": true,
	"sk-ssh-ed25519@openssh.com": true, "sk-ecdsa-sha2-nistp256@openssh.com": true,
}

// Key is one parsed public key.
type Key struct {
	Options     string
	Type        string
	Blob        string // base64
	Comment     string
	Fingerprint string
}

// Record is airctl's stored knowledge of a key.
type Record struct {
	User        string
	Fingerprint string
	Name        string
	PublicKey   string
	Status      string
	AddedBy     string
	CreatedAt   int64
	UpdatedAt   int64
}

// Line renders the key as an authorized_keys line.
func (k Key) Line() string {
	parts := []string{}
	if k.Options != "" {
		parts = append(parts, k.Options)
	}
	parts = append(parts, k.Type, k.Blob)
	if k.Comment != "" {
		parts = append(parts, k.Comment)
	}
	return strings.Join(parts, " ")
}

// Fingerprint computes the OpenSSH SHA256 fingerprint of a base64 blob.
func Fingerprint(blob []byte) string {
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func splitOptions(line string) (opts, rest string) {
	inQuote := false
	for i, r := range line {
		switch {
		case r == '"':
			inQuote = !inQuote
		case r == '\\' && inQuote:
			// skip escaped char handled by loop naturally
		case (r == ' ' || r == '\t') && !inQuote:
			return line[:i], strings.TrimLeft(line[i:], " \t")
		}
	}
	return line, ""
}

// Parse parses one authorized_keys/public-key line.
func Parse(line string) (Key, error) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return Key{}, &validate.Error{Msg: "empty or comment line"}
	}
	if err := validate.NoControl(strings.ReplaceAll(line, "\t", " "), "public key"); err != nil {
		return Key{}, err
	}
	var k Key
	fields := strings.Fields(line)
	if !keyTypes[fields[0]] {
		var rest string
		k.Options, rest = splitOptions(line)
		fields = strings.Fields(rest)
		if len(fields) == 0 || !keyTypes[fields[0]] {
			return Key{}, &validate.Error{Msg: "unsupported or missing key type"}
		}
	}
	if len(fields) < 2 {
		return Key{}, &validate.Error{Msg: "missing key data"}
	}
	k.Type = fields[0]
	k.Blob = fields[1]
	k.Comment = strings.Join(fields[2:], " ")
	raw, err := base64.StdEncoding.DecodeString(k.Blob)
	if err != nil || len(raw) < 8 {
		return Key{}, &validate.Error{Msg: "invalid key data"}
	}
	n := binary.BigEndian.Uint32(raw[:4])
	if int(n)+4 > len(raw) || string(raw[4:4+n]) != k.Type {
		return Key{}, &validate.Error{Msg: "key data does not match key type"}
	}
	k.Fingerprint = Fingerprint(raw)
	return k, nil
}

// ParseSingle parses user-supplied key material that must be exactly one key
// without options (prevents smuggling several keys or forced commands).
func ParseSingle(text string) (Key, error) {
	t := strings.TrimSpace(text)
	if strings.ContainsAny(t, "\r\n") {
		return Key{}, &validate.Error{Msg: "exactly one public key line expected"}
	}
	k, err := Parse(t)
	if err != nil {
		return Key{}, err
	}
	if k.Options != "" {
		return Key{}, &validate.Error{Msg: "key options are not accepted"}
	}
	return k, nil
}

type line struct {
	raw      string
	key      *Key
	disabled bool
}

// File is a parsed authorized_keys file that preserves unknown lines.
type File struct{ lines []line }

// ParseFile parses authorized_keys content. Unparseable lines are kept verbatim.
func ParseFile(content string) *File {
	f := &File{}
	for _, raw := range strings.Split(strings.TrimRight(content, "\n"), "\n") {
		if raw == "" && len(f.lines) == 0 && content == "" {
			break
		}
		l := line{raw: raw}
		body := raw
		if strings.HasPrefix(raw, DisabledPrefix) {
			body = strings.TrimPrefix(raw, DisabledPrefix)
			l.disabled = true
		}
		if k, err := Parse(body); err == nil {
			l.key = &k
		} else {
			l.disabled = false
		}
		f.lines = append(f.lines, l)
	}
	return f
}

// Render returns the file content.
func (f *File) Render() string {
	var b strings.Builder
	for _, l := range f.lines {
		b.WriteString(l.raw)
		b.WriteByte('\n')
	}
	return b.String()
}

// Entry is a key visible in the file.
type Entry struct {
	Key      Key
	Disabled bool
}

// Entries lists keys in file order.
func (f *File) Entries() []Entry {
	var out []Entry
	for _, l := range f.lines {
		if l.key != nil {
			out = append(out, Entry{Key: *l.key, Disabled: l.disabled})
		}
	}
	return out
}

// Active returns the sorted fingerprints of enabled keys.
func (f *File) Active() []string {
	set := map[string]bool{}
	for _, l := range f.lines {
		if l.key != nil && !l.disabled {
			set[l.key.Fingerprint] = true
		}
	}
	out := make([]string, 0, len(set))
	for fp := range set {
		out = append(out, fp)
	}
	sort.Strings(out)
	return out
}

func (f *File) find(fp string) int {
	for i, l := range f.lines {
		if l.key != nil && l.key.Fingerprint == fp {
			return i
		}
	}
	return -1
}

// Has reports whether the fingerprint appears (enabled or disabled).
func (f *File) Has(fp string) bool { return f.find(fp) >= 0 }

// Add appends an enabled key.
func (f *File) Add(k Key) error {
	if f.Has(k.Fingerprint) {
		return &validate.Error{Msg: fmt.Sprintf("key %s already present", k.Fingerprint)}
	}
	kk := k
	f.lines = append(f.lines, line{raw: k.Line(), key: &kk})
	return nil
}

// Disable comments out a key with the airctl marker.
func (f *File) Disable(fp string) error {
	i := f.find(fp)
	if i < 0 || f.lines[i].disabled {
		return &validate.Error{Msg: fmt.Sprintf("key %s not active in file", fp)}
	}
	f.lines[i].raw = DisabledPrefix + f.lines[i].raw
	f.lines[i].disabled = true
	return nil
}

// Enable restores an airctl-disabled key.
func (f *File) Enable(fp string) error {
	i := f.find(fp)
	if i < 0 || !f.lines[i].disabled {
		return &validate.Error{Msg: fmt.Sprintf("key %s not disabled in file", fp)}
	}
	f.lines[i].raw = strings.TrimPrefix(f.lines[i].raw, DisabledPrefix)
	f.lines[i].disabled = false
	return nil
}

// Remove deletes a key line.
func (f *File) Remove(fp string) error {
	i := f.find(fp)
	if i < 0 {
		return &validate.Error{Msg: fmt.Sprintf("key %s not in file", fp)}
	}
	f.lines = append(f.lines[:i], f.lines[i+1:]...)
	return nil
}

// CheckDelta verifies that the active set changed exactly by add/remove.
// This is the C5 guard: the new file can only differ by the declared keys.
func CheckDelta(before, after *File, add, remove []string) error {
	want := map[string]bool{}
	for _, fp := range before.Active() {
		want[fp] = true
	}
	for _, fp := range remove {
		delete(want, fp)
	}
	for _, fp := range add {
		want[fp] = true
	}
	got := after.Active()
	if len(got) != len(want) {
		return &validate.Error{Msg: "authorized_keys change exceeds declared delta"}
	}
	for _, fp := range got {
		if !want[fp] {
			return &validate.Error{Msg: "authorized_keys change exceeds declared delta: " + fp}
		}
	}
	return nil
}
