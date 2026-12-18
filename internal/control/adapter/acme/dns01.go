package acme

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// WebhookDNS01 implements port.DNS01Provider by delegating TXT record
// creation and cleanup to a configured DNS automation webhook.
type WebhookDNS01 struct {
	Endpoint string
	Token    string
	Client   *http.Client
}

// TXTDigest computes the RFC 8555 §8.4 DNS-01 TXT record value for keyAuth
// (base64url without padding of SHA-256(keyAuth)). If keyAuth is already a
// 43-char base64url digest without '.', it is returned as-is.
func TXTDigest(keyAuth string) string {
	if !strings.Contains(keyAuth, ".") && len(keyAuth) == 43 {
		return keyAuth
	}
	sum := sha256.Sum256([]byte(keyAuth))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (w *WebhookDNS01) post(ctx context.Context, action, domain, keyAuth string) error {
	if w.Endpoint == "" {
		return fmt.Errorf("dns01 webhook endpoint empty")
	}
	cleanDomain := strings.TrimPrefix(domain, "*.")
	txt := TXTDigest(keyAuth)
	body, _ := json.Marshal(map[string]string{
		"action":   action,
		"domain":   cleanDomain,
		"fqdn":     "_acme-challenge." + cleanDomain,
		"txt":      txt,
		"key_auth": keyAuth,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.Endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if w.Token != "" {
		req.Header.Set("Authorization", "Bearer "+w.Token)
	}
	cl := w.Client
	if cl == nil {
		cl = &http.Client{Timeout: 10 * time.Second}
	}
	res, err := cl.Do(req)
	if err != nil {
		return err
	}
	res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("dns01 %s %s: status %d", action, domain, res.StatusCode)
	}
	return nil
}

func (w *WebhookDNS01) Present(ctx context.Context, domain, keyAuth string) error {
	return w.post(ctx, "present", domain, keyAuth)
}

func (w *WebhookDNS01) CleanUp(ctx context.Context, domain, keyAuth string) error {
	return w.post(ctx, "cleanup", domain, keyAuth)
}
