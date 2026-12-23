package port

import (
	"bytes"
	"errors"
	"testing"
)

type stubSealer struct{}

func (stubSealer) Seal(b Binding, pt []byte) ([]byte, error) {
	return append(b.AdditionalData(), pt...), nil
}

func (stubSealer) Open(b Binding, ct []byte) ([]byte, error) {
	ad := b.AdditionalData()
	if !bytes.HasPrefix(ct, ad) {
		return nil, errors.New("binding mismatch")
	}
	return ct[len(ad):], nil
}

func TestSealAndOpenJSON(t *testing.T) {
	type secret struct {
		Token string `json:"token"`
	}
	b := Binding{Table: "notify_channels", Row: "ch-1", Purpose: "notify-channel-secret"}
	ct, err := SealJSON(stubSealer{}, b, secret{Token: "abc123"})
	if err != nil {
		t.Fatalf("SealJSON: %v", err)
	}
	got, err := OpenJSON[secret](stubSealer{}, b, ct)
	if err != nil || got.Token != "abc123" {
		t.Fatalf("OpenJSON = (%+v, %v)", got, err)
	}
	other := Binding{Table: "notify_channels", Row: "ch-2", Purpose: "notify-channel-secret"}
	if _, err := OpenJSON[secret](stubSealer{}, other, ct); err == nil {
		t.Fatalf("expected binding mismatch error")
	}
}
