package hashchain

import "testing"

func TestVerify(t *testing.T) {
	h1 := Hash(Genesis, []byte("a"))
	h2 := Hash(h1, []byte("b"))
	ok := []Link{{1, Genesis, h1, h1}, {2, h1, h2, h2}}
	if bad, head := Verify(ok); bad != 0 || head != h2 {
		t.Fatal(bad, head)
	}
	for name, ls := range map[string][]Link{
		"edited":   {{1, Genesis, h1, h1}, {2, h1, h2, "x"}},
		"relinked": {{1, Genesis, h1, h1}, {2, Genesis, h2, h2}},
		"gap":      {{1, Genesis, h1, h1}, {3, h1, h2, h2}},
	} {
		if bad, _ := Verify(ls); bad == 0 {
			t.Errorf("%s accepted", name)
		}
	}
}
