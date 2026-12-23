package module

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// ItemFact pairs a list item name with its preloaded authorization Resource
// so the PEP can filter the list in O(1) database transactions.
type ItemFact struct {
	Name     string
	Resource Resource
}

// SliceItems builds a ListItems projection for handlers returning []Item.
func SliceItems[Item any](op api.Op, kind string, nameOf func(Item) string) *ListItems {
	return &ListItems{
		Op:   op,
		Kind: kind,
		Names: func(res any) []string {
			items, _ := res.([]Item)
			names := make([]string, 0, len(items))
			for _, it := range items {
				names = append(names, nameOf(it))
			}
			return names
		},
		Keep: func(res any, keep func(string) bool) any {
			items, _ := res.([]Item)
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

// StreamItems builds a ListItems filter for streaming handlers emitting one Item per frame.
func StreamItems[Item any](op api.Op, kind string, nameOf func(Item) string) *ListItems {
	return &ListItems{
		Op:   op,
		Kind: kind,
		ItemName: func(v any) string {
			it, ok := v.(Item)
			if !ok {
				return ""
			}
			return nameOf(it)
		},
	}
}

// FieldItems builds a ListItems projection for handlers returning a struct Res
// containing a slice field of Item.
func FieldItems[Res any, Item any](op api.Op, kind string, get func(Res) []Item, set func(Res, []Item) Res, nameOf func(Item) string) *ListItems {
	return &ListItems{
		Op:   op,
		Kind: kind,
		Names: func(res any) []string {
			r, _ := res.(Res)
			items := get(r)
			names := make([]string, 0, len(items))
			for _, it := range items {
				names = append(names, nameOf(it))
			}
			return names
		},
		Keep: func(res any, keep func(string) bool) any {
			r, _ := res.(Res)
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

// FieldItemsWithFacts builds a ListItems projection that batch-loads
// authoritative Resource facts for result items with ctx in O(1) DB
// transactions rather than reconstructing facts from wire DTOs.
func FieldItemsWithFacts[Res any, Item any](op api.Op, kind string, get func(Res) []Item, set func(Res, []Item) Res, nameOf func(Item) string, load func(ctx context.Context, items []Item) ([]ItemFact, error)) *ListItems {
	li := FieldItems(op, kind, get, set, nameOf)
	li.LoadFacts = func(ctx context.Context, res any) ([]ItemFact, error) {
		r, _ := res.(Res)
		return load(ctx, get(r))
	}
	return li
}
