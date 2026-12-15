// Package acme is the control service's ACME client (port.ACME) over
// golang.org/x/crypto/acme (the only package allowed to import it): it
// registers the account and turns a certificate request into a chain by
// the RFC 8555 order flow with HTTP-01 challenges. The certificate's key
// never reaches it: the order is finalized with the host agent's request.
package acme

import (
	"context"
	"crypto"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	xacme "golang.org/x/crypto/acme"
)

// Client is the ACME client.
type Client struct {
	// HTTP is the client for the ACME server (nil: a 30s timeout client).
	HTTP *http.Client
}

func (c Client) client(dir string, key crypto.Signer, kid string) *xacme.Client {
	h := c.HTTP
	if h == nil {
		h = &http.Client{Timeout: 30 * time.Second}
	}
	return &xacme.Client{Key: key, DirectoryURL: dir, HTTPClient: h, KID: xacme.KeyID(kid), UserAgent: "airctl"}
}

// Register creates (or finds) the account of key and returns its URL.
func (c Client) Register(ctx context.Context, dir string, key crypto.Signer, contact []string) (string, error) {
	cl := c.client(dir, key, "")
	a, err := cl.Register(ctx, &xacme.Account{Contact: contact}, xacme.AcceptTOS)
	if errors.Is(err, xacme.ErrAccountAlreadyExists) {
		a, err = cl.GetReg(ctx, "")
	}
	if err != nil {
		return "", fmt.Errorf("acme account: %w", err)
	}
	return a.URI, nil
}

var _ port.ACME = Client{}

// Issue orders a certificate for domains, answers the HTTP-01 challenges
// through r and finalizes with csr (DER); it returns the PEM chain.
func (c Client) Issue(ctx context.Context, dir string, key crypto.Signer, kid string, domains []string, csr []byte, r port.ACMEResponder) (string, error) {
	cl := c.client(dir, key, kid)
	o, err := cl.AuthorizeOrder(ctx, xacme.DomainIDs(domains...))
	if err != nil {
		return "", fmt.Errorf("acme order: %w", err)
	}
	for _, u := range o.AuthzURLs {
		z, err := cl.GetAuthorization(ctx, u)
		if err != nil {
			return "", fmt.Errorf("acme authorization: %w", err)
		}
		if z.Status == xacme.StatusValid {
			continue
		}
		var ch *xacme.Challenge
		for _, x := range z.Challenges {
			if x.Type == "http-01" {
				ch = x
			}
		}
		if ch == nil {
			return "", fmt.Errorf("acme authorization for %s offers no http-01 challenge", z.Identifier.Value)
		}
		ka, err := cl.HTTP01ChallengeResponse(ch.Token)
		if err != nil {
			return "", err
		}
		r.Put(ch.Token, ka)
		_, err = cl.Accept(ctx, ch)
		if err == nil {
			_, err = cl.WaitAuthorization(ctx, z.URI)
		}
		r.Remove(ch.Token)
		if err != nil {
			return "", fmt.Errorf("acme challenge for %s: %w", z.Identifier.Value, err)
		}
	}
	if _, err := cl.WaitOrder(ctx, o.URI); err != nil {
		return "", fmt.Errorf("acme order: %w", err)
	}
	ders, _, err := cl.CreateOrderCert(ctx, o.FinalizeURL, csr, true)
	if err != nil {
		return "", fmt.Errorf("acme finalize: %w", err)
	}
	var out []byte
	for _, d := range ders {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d})...)
	}
	return string(out), nil
}
