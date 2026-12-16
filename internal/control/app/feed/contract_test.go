package feed

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

func TestConsumedEventDefinitionsUseTypedPayloads(t *testing.T) {
	defs := ConsumedEvents(nil)
	got := map[string]reflect.Type{}
	for _, def := range defs {
		got[def.Kind] = def.PayloadType
	}
	if got[KindDraft] != reflect.TypeFor[api.NotifyDraft]() || got[KindScan] != reflect.TypeFor[api.FsScanned]() {
		t.Fatalf("typed event definitions = %#v", got)
	}
	if err := ValidateHandlers(nil, defs); err == nil {
		t.Fatal("handlers with a missing typed event were accepted")
	}
}

func TestValidateHandlersRejectsDuplicateOrMismatchedDefinitions(t *testing.T) {
	h := TypedHandler(KindDraft, func(context.Context, api.Event, string, *api.NotifyDraft) error { return nil })
	if err := ValidateHandlers([]Handler{h, h}, []EventDefinition{{Kind: KindDraft, PayloadType: reflect.TypeFor[api.NotifyDraft]()}}); err == nil || !strings.Contains(err.Error(), "duplicate event handler") {
		t.Fatalf("duplicate handlers were accepted: %v", err)
	}
	w := TypedHandler(KindDraft, func(context.Context, api.Event, string, *api.FsScanned) error { return nil })
	if err := ValidateHandlers([]Handler{w}, []EventDefinition{{Kind: KindDraft, PayloadType: reflect.TypeFor[api.NotifyDraft]()}}); err == nil || !strings.Contains(err.Error(), "payload type") {
		t.Fatalf("mismatched payload type was accepted: %v", err)
	}
}
