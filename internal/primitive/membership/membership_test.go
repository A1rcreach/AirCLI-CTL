package membership

import "testing"

// The exclusivity rules on one listing: a claimed project covers its
// members; a member claimed alone splits its unclaimed project; an
// unclaimed member is not a unit; a one-off run is never a member.
func TestJudge(t *testing.T) {
	objs := []Object{
		{Kind: Project, Name: "shop"}, {Kind: Container, Name: "shop-web-1", Project: "shop"},
		{Kind: Project, Name: "blog"}, {Kind: Container, Name: "blog-db-1", Project: "blog"}, {Kind: Container, Name: "blog-web-1", Project: "blog"},
		{Kind: Project, Name: "wiki"}, {Kind: Container, Name: "wiki-app-1", Project: "wiki"},
		{Kind: Container, Name: "wiki-run-x", Project: "wiki", Oneoff: true}, {Kind: Container, Name: "lone"}, {Kind: Container, Name: "mine"},
	}
	own := Owners{Projects: map[string]string{"shop": "shop"}, Containers: map[string]string{"blog-db-1": "db", "mine": "mine"}}
	want := []Rule{Claimed, Claimed, Split, Claimed, Split, Free, Member, Free, Free, Claimed}
	got := Judge(objs, own)
	for i, v := range got {
		if v.Rule != want[i] {
			t.Errorf("%s: %s, want %s (%s)", objs[i].Name, v.Rule, want[i], v.Reason)
		}
	}
	if !got[1].ViaProject || got[1].Service != "shop" || got[3].ViaProject || got[3].Service != "db" {
		t.Fatalf("%+v %+v", got[1], got[3])
	}
}
