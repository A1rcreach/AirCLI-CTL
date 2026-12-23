// Package tmpl renders strict allowlisted placeholder templates ("{{ .field }}")
// with context-appropriate escaping and zero code execution or template injection.
package tmpl

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"strings"
)

// Escaper transforms a raw placeholder value for a target output format.
type Escaper func(string) string

// PlainText returns the value unchanged.
func PlainText(s string) string { return s }

// JSON returns a JSON-safe string body (without surrounding quotes).
func JSON(s string) string {
	raw, _ := json.Marshal(s)
	if len(raw) >= 2 {
		return string(raw[1 : len(raw)-1])
	}
	return ""
}

// SlackMrkdwn escapes &, <, and > per Slack mrkdwn rules.
func SlackMrkdwn(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	return r.Replace(s)
}

// TelegramHTML escapes HTML special characters for Telegram HTML parse_mode.
func TelegramHTML(s string) string {
	return html.EscapeString(s)
}

// RejectCRLF rejects strings containing CR, LF, or NUL (prevents email/HTTP header injection).
func RejectCRLF(s string) error {
	if strings.ContainsAny(s, "\r\n\x00") {
		return errors.New("tmpl: header value contains CR, LF, or NUL")
	}
	return nil
}

type node struct {
	literal string
	field   string
}

// Template is a compiled, immutable placeholder template.
type Template struct {
	nodes []node
}

// Parse compiles src using only placeholders in allowedFields.
// Any unknown placeholder, nested delimiter, or unclosed tag is rejected.
func Parse(src string, allowedFields map[string]bool) (*Template, error) {
	var nodes []node
	rest := src
	for {
		openIdx := strings.Index(rest, "{{")
		if openIdx < 0 {
			if strings.Contains(rest, "}}") {
				return nil, errors.New("tmpl: stray closing delimiter")
			}
			if rest != "" {
				nodes = append(nodes, node{literal: rest})
			}
			break
		}
		if openIdx > 0 {
			lit := rest[:openIdx]
			if strings.Contains(lit, "}}") {
				return nil, errors.New("tmpl: stray closing delimiter")
			}
			nodes = append(nodes, node{literal: lit})
		}
		afterOpen := rest[openIdx+2:]
		closeIdx := strings.Index(afterOpen, "}}")
		if closeIdx < 0 {
			return nil, errors.New("tmpl: unclosed placeholder")
		}
		expr := strings.TrimSpace(afterOpen[:closeIdx])
		if strings.Contains(expr, "{{") || !strings.HasPrefix(expr, ".") {
			return nil, fmt.Errorf("tmpl: invalid placeholder %q", expr)
		}
		field := expr[1:]
		if !isValidFieldName(field) {
			return nil, fmt.Errorf("tmpl: invalid field name %q", field)
		}
		if allowedFields != nil && !allowedFields[field] {
			return nil, fmt.Errorf("tmpl: field %q is not allowlisted", field)
		}
		nodes = append(nodes, node{field: field})
		rest = afterOpen[closeIdx+2:]
	}
	return &Template{nodes: nodes}, nil
}

func isValidFieldName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

// Render evaluates the compiled template against data using esc (PlainText if nil).
func (t *Template) Render(data map[string]string, esc Escaper) string {
	if esc == nil {
		esc = PlainText
	}
	var b strings.Builder
	for _, n := range t.nodes {
		if n.field == "" {
			b.WriteString(n.literal)
			continue
		}
		b.WriteString(esc(data[n.field]))
	}
	return b.String()
}
