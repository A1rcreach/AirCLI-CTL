package unit

import (
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

// DropIn is airctl's rendered drop-in of a service: the unit it extends,
// its text and the text's digest.
type DropIn struct {
	Unit   string
	Text   string
	Digest string
}

// Render renders the overrides of s as airctl's drop-in. List settings
// start with their empty assignment (ExecStart=, Environment=, ...),
// which systemd reads as "clear what was set before".
func Render(s service.Spec, o Options) (DropIn, error) {
	fields, err := Overrides(s, o)
	if err != nil {
		return DropIn{}, err
	}
	text := Text(fields)
	return DropIn{Unit: s.Runtime.Systemd.Unit.Name, Text: text, Digest: sha256hex.Sum([]byte(text))}, nil
}

// Text renders fields as drop-in text, one section after the other in
// the order the fields name them.
func Text(fields []Field) string {
	var b strings.Builder
	b.WriteString("# Managed by airctl. Do not edit; changes are overwritten.\n")
	section := ""
	for _, f := range fields {
		if f.Section != section {
			if section != "" {
				b.WriteByte('\n')
			}
			section = f.Section
			b.WriteString("[" + section + "]\n")
		}
		if f.Reset {
			b.WriteString(f.Key + "=\n")
		}
		for _, v := range f.Values {
			b.WriteString(f.Key + "=" + v + "\n")
		}
	}
	return b.String()
}
