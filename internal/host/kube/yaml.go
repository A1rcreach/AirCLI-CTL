package kube

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// parseYAML reads the YAML a kubeconfig is written in: block mappings
// and block sequences of plain, single- or double-quoted scalars, with
// comments, the empty flow collections {} and [] and a leading document
// marker. Anything else (anchors, tags, multi-line scalars, non-empty
// flow collections, several documents) is refused rather than guessed:
// kubectl and the distributions write nothing else.
func parseYAML(text string) (any, error) {
	var ls []yline
	for i, raw := range strings.Split(text, "\n") {
		raw = strings.TrimRight(raw, " \r")
		body := strings.TrimLeft(raw, " ")
		if strings.HasPrefix(body, "\t") {
			return nil, fault.User(fault.Invalid, "err.detail.kube.yaml_tab", map[string]string{"line": fmt.Sprint(i + 1)}, "line %d: tab indentation", i+1)
		}
		body = uncomment(body)
		if body == "" {
			continue
		}
		if body == "---" {
			if len(ls) > 0 {
				return nil, fault.User(fault.Invalid, "err.detail.kube.yaml_second_document", map[string]string{"line": fmt.Sprint(i + 1)}, "line %d: a second document", i+1)
			}
			continue
		}
		ls = append(ls, yline{n: i + 1, indent: len(raw) - len(strings.TrimLeft(raw, " ")), text: body})
	}
	if len(ls) == 0 {
		return map[string]any{}, nil
	}
	p := &yparser{ls: ls}
	v, err := p.block(ls[0].indent)
	if err != nil {
		return nil, err
	}
	if p.i < len(p.ls) {
		return nil, fault.User(fault.Invalid, "err.detail.kube.yaml_indent", map[string]string{"line": fmt.Sprint(p.ls[p.i].n)}, "line %d: unexpected indentation", p.ls[p.i].n)
	}
	return v, nil
}

type yline struct {
	n, indent int
	text      string
}

type yparser struct {
	ls []yline
	i  int
}

// uncomment drops a comment: # at the start or after a blank, outside
// quotes.
func uncomment(s string) string {
	var q byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case q != 0:
			if c == '\\' && q == '"' {
				i++
			} else if c == q {
				q = 0
			}
		case c == '\'' || c == '"':
			if i == 0 || s[i-1] == ' ' || s[i-1] == ':' || s[i-1] == '-' {
				q = c
			}
		case c == '#' && (i == 0 || s[i-1] == ' '):
			return strings.TrimRight(s[:i], " ")
		}
	}
	return s
}

// block reads the mapping or sequence whose lines start at indent.
func (p *yparser) block(indent int) (any, error) {
	l := p.ls[p.i]
	if l.indent != indent {
		return nil, fault.User(fault.Invalid, "err.detail.kube.yaml_indent", map[string]string{"line": fmt.Sprint(l.n)}, "line %d: unexpected indentation", l.n)
	}
	if l.text == "-" || strings.HasPrefix(l.text, "- ") {
		return p.sequence(indent)
	}
	return p.mapping(indent)
}

func (p *yparser) sequence(indent int) (any, error) {
	out := []any{}
	for p.i < len(p.ls) && p.ls[p.i].indent == indent {
		l := p.ls[p.i]
		if l.text != "-" && !strings.HasPrefix(l.text, "- ") {
			break // the next key of the mapping the sequence is the value of
		}
		rest := strings.TrimLeft(strings.TrimPrefix(l.text, "-"), " ")
		if rest == "" {
			p.i++
			if p.i >= len(p.ls) || p.ls[p.i].indent <= indent {
				out = append(out, nil)
				continue
			}
			v, err := p.block(p.ls[p.i].indent)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
			continue
		}
		at := indent + len(l.text) - len(rest)
		if _, _, isKey, err := key(rest, l.n); err != nil {
			return nil, err
		} else if isKey || rest == "-" || strings.HasPrefix(rest, "- ") {
			p.ls[p.i] = yline{n: l.n, indent: at, text: rest}
			v, err := p.block(at)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
			continue
		}
		v, err := scalar(rest, l.n)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
		p.i++
	}
	return out, nil
}

func (p *yparser) mapping(indent int) (any, error) {
	out := map[string]any{}
	for p.i < len(p.ls) && p.ls[p.i].indent == indent {
		l := p.ls[p.i]
		k, rest, isKey, err := key(l.text, l.n)
		if err != nil {
			return nil, err
		}
		if !isKey {
			return nil, fault.User(fault.Invalid, "err.detail.kube.yaml_mapping_key", map[string]string{"line": fmt.Sprint(l.n)}, "line %d: expected a mapping key", l.n)
		}
		if _, dup := out[k]; dup {
			return nil, fault.User(fault.Invalid, "err.detail.kube.yaml_key_twice", map[string]string{"line": fmt.Sprint(l.n), "key": k}, "line %d: key %s twice", l.n, k)
		}
		p.i++
		if rest != "" {
			v, err := scalar(rest, l.n)
			if err != nil {
				return nil, err
			}
			out[k] = v
			continue
		}
		switch {
		case p.i < len(p.ls) && p.ls[p.i].indent > indent:
			v, err := p.block(p.ls[p.i].indent)
			if err != nil {
				return nil, err
			}
			out[k] = v
		case p.i < len(p.ls) && p.ls[p.i].indent == indent && (p.ls[p.i].text == "-" || strings.HasPrefix(p.ls[p.i].text, "- ")):
			v, err := p.sequence(indent)
			if err != nil {
				return nil, err
			}
			out[k] = v
		default:
			out[k] = nil
		}
	}
	return out, nil
}

// key splits "key: rest" (the key plain or quoted); isKey is false for
// a line that is a scalar.
func key(s string, n int) (string, string, bool, error) {
	if s[0] == '"' || s[0] == '\'' {
		end := closing(s)
		if end < 0 {
			return "", "", false, fault.User(fault.Invalid, "err.detail.kube.yaml_quote", map[string]string{"line": fmt.Sprint(n)}, "line %d: unterminated quote", n)
		}
		after := s[end+1:]
		if !strings.HasPrefix(after, ":") {
			return "", "", false, nil
		}
		k, err := scalar(s[:end+1], n)
		if err != nil {
			return "", "", false, err
		}
		return k.(string), strings.TrimLeft(after[1:], " "), true, nil
	}
	i := strings.Index(s, ": ")
	if i < 0 {
		if strings.HasSuffix(s, ":") {
			i = len(s) - 1
		} else {
			return "", "", false, nil
		}
	}
	k := s[:i]
	if strings.ContainsAny(k[:1], "&*!|>{[") {
		return "", "", false, fault.User(fault.Invalid, "err.detail.kube.yaml_key", map[string]string{"line": fmt.Sprint(n), "key": k}, "line %d: unsupported YAML key %q", n, k)
	}
	rest := ""
	if i+1 < len(s) {
		rest = strings.TrimLeft(s[i+1:], " ")
	}
	return k, rest, true, nil
}

// closing is the index of the quote closing the one s starts with (-1 =
// none).
func closing(s string) int {
	q := s[0]
	for i := 1; i < len(s); i++ {
		switch {
		case q == '"' && s[i] == '\\':
			i++
		case q == '\'' && s[i] == '\'' && i+1 < len(s) && s[i+1] == '\'':
			i++
		case s[i] == q:
			return i
		}
	}
	return -1
}

// scalar reads a scalar: quoted (with its escapes), {} or [] (empty), or
// plain text (null and ~ are nothing).
func scalar(s string, n int) (any, error) {
	switch s {
	case "{}":
		return map[string]any{}, nil
	case "[]":
		return []any{}, nil
	case "null", "~":
		return nil, nil
	}
	switch s[0] {
	case '"':
		if closing(s) != len(s)-1 {
			return nil, fault.User(fault.Invalid, "err.detail.kube.yaml_after_quote", map[string]string{"line": fmt.Sprint(n)}, "line %d: text after a quoted scalar", n)
		}
		v, err := strconv.Unquote(s)
		if err != nil {
			return nil, fault.User(fault.Invalid, "err.detail.kube.yaml_detail", map[string]string{"line": fmt.Sprint(n)}, "line %d: %v", n, err)
		}
		return v, nil
	case '\'':
		if closing(s) != len(s)-1 {
			return nil, fault.User(fault.Invalid, "err.detail.kube.yaml_after_quote", map[string]string{"line": fmt.Sprint(n)}, "line %d: text after a quoted scalar", n)
		}
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'"), nil
	case '&', '*', '!', '|', '>', '{', '[', '@', '%':
		return nil, fault.User(fault.Invalid, "err.detail.kube.yaml_unsupported", map[string]string{"line": fmt.Sprint(n), "text": s}, "line %d: unsupported YAML %q", n, s)
	}
	return s, nil
}
