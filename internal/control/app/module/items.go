package module

import (
	"context"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// ItemFact pairs a list item name with its preloaded authorization Resource
// so the PEP can filter the list in O(1) database transactions.
type ItemFact struct {
	Name     string
	Resource Resource
}

func mustAssert[T any](op api.Op, kind, where string, res any) T {
	v, ok := res.(T)
	if !ok {
		panic(fmt.Sprintf("module list filter type mismatch: op=%s kind=%s where=%s want=%T got=%T", op, kind, where, *new(T), res))
	}
	return v
}

// SliceItems builds a ListFilter projection for handlers returning []Item.
func SliceItems[Item any](op api.Op, kind string, nameOf func(Item) string) *ListFilter {
	return &ListFilter{
		ItemScope: ItemScope{Op: op, Kind: kind},
		Names: func(res any) []string {
			items := mustAssert[[]Item](op, kind, "SliceItems.Names", res)
			names := make([]string, 0, len(items))
			for _, it := range items {
				names = append(names, nameOf(it))
			}
			return names
		},
		Keep: func(res any, keep func(string) bool) any {
			items := mustAssert[[]Item](op, kind, "SliceItems.Keep", res)
			out := make([]Item, 0, len(items))
			for _, it := range items {
				if keep(nameOf(it)) {
					out = append(out, it)
				}
			}
			return out
		},
	}
}

// StreamItems builds a StreamFilter for streaming handlers emitting one Item per frame.
func StreamItems[Item any](op api.Op, kind string, nameOf func(Item) string) *StreamFilter {
	return &StreamFilter{
		ItemScope: ItemScope{Op: op, Kind: kind},
		ItemName: func(v any) string {
			it, ok := v.(Item)
			if !ok {
				panic(fmt.Sprintf("module stream filter type mismatch: op=%s kind=%s want=%T got=%T", op, kind, *new(Item), v))
			}
			return nameOf(it)
		},
	}
}

// FieldItems builds a ListFilter projection for handlers returning a struct Res
// containing a slice field of Item.
func FieldItems[Res any, Item any](op api.Op, kind string, get func(Res) []Item, set func(Res, []Item) Res, nameOf func(Item) string) *ListFilter {
	return &ListFilter{
		ItemScope: ItemScope{Op: op, Kind: kind},
		Names: func(res any) []string {
			r := mustAssert[Res](op, kind, "FieldItems.Names", res)
			items := get(r)
			names := make([]string, 0, len(items))
			for _, it := range items {
				names = append(names, nameOf(it))
			}
			return names
		},
		Keep: func(res any, keep func(string) bool) any {
			r := mustAssert[Res](op, kind, "FieldItems.Keep", res)
			items := get(r)
			out := make([]Item, 0, len(items))
			for _, it := range items {
				if keep(nameOf(it)) {
					out = append(out, it)
				}
			}
			return set(r, out)
		},
	}
}

// FieldItemsWithFacts builds a ListFilter projection that batch-loads
// authoritative Resource facts for result items with ctx in O(1) DB
// transactions rather than reconstructing facts from wire DTOs.
func FieldItemsWithFacts[Res any, Item any](op api.Op, kind string, get func(Res) []Item, set func(Res, []Item) Res, nameOf func(Item) string, load func(ctx context.Context, items []Item) ([]ItemFact, error)) *ListFilter {
	lf := FieldItems(op, kind, get, set, nameOf)
	lf.LoadFacts = func(ctx context.Context, res any) ([]ItemFact, error) {
		r := mustAssert[Res](op, kind, "FieldItemsWithFacts.LoadFacts", res)
		return load(ctx, get(r))
	}
	return lf
}
