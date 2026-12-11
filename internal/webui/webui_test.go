package webui

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakes"
)

type fakeCaller struct{ ops *[]api.Op }

func (f fakeCaller) Call(op api.Op, params, out any) error {
	*f.ops = append(*f.ops, op)
	return nil
}
func (fakeCaller) Close() error { return nil }

func setup(t *testing.T) (*Server, string, *[]api.Op) {
	t.Helper()
	l, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	var ops []api.Op
	s, link := New(l, &fakes.IDs{}, func() (Caller, error) { return fakeCaller{&ops}, nil })
	return s, link, &ops
}

func do(s *Server, method, target, cookie string, body string, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.Host = s.host
	if cookie != "" {
		r.AddCookie(&http.Cookie{Name: cookieName, Value: cookie})
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func TestLoginIsOneTimeAndRequired(t *testing.T) {
	s, link, _ := setup(t)
	if w := do(s, "GET", "/", "", "", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", w.Code)
	}
	if w := do(s, "GET", "/login?t=wrong", "", "", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("bad token: %d", w.Code)
	}
	u, _ := url.Parse(link)
	w := do(s, "GET", u.RequestURI(), "", "", nil)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("login: %d", w.Code)
	}
	ck := w.Result().Cookies()[0]
	if !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie %+v", ck)
	}
	if w := do(s, "GET", u.RequestURI(), "", "", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("token reused: %d", w.Code)
	}
	if w := do(s, "GET", "/", ck.Value, "", nil); w.Code != 200 || !strings.Contains(w.Body.String(), "/app.js") {
		t.Fatalf("page: %d", w.Code)
	}
	if w := do(s, "GET", "/", "forged", "", nil); w.Code != http.StatusUnauthorized {
		t.Fatal("forged cookie accepted")
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.Host = "evil.example:80"
	r.AddCookie(ck)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, r)
	if rec.Code != http.StatusForbidden {
		t.Fatal("foreign Host accepted")
	}
}

func TestListenLoopbackOnly(t *testing.T) {
	for _, a := range []string{"0.0.0.0:0", "[::]:0", "192.168.1.2:8080", "localhost:0", ":8080"} {
		if l, err := Listen(a); err == nil {
			l.Close()
			t.Fatalf("%s accepted", a)
		}
	}
}

func TestActionsBecomeNotifyOps(t *testing.T) {
	s, link, ops := setup(t)
	u, _ := url.Parse(link)
	ck := do(s, "GET", u.RequestURI(), "", "", nil).Result().Cookies()[0].Value
	json := map[string]string{"Content-Type": "application/json", csrfHeader: "1"}
	if w := do(s, "POST", "/api/read", ck, `{"ids":[3]}`, map[string]string{"Content-Type": "application/json"}); w.Code != http.StatusForbidden {
		t.Fatal("POST without the page header accepted")
	}
	do(s, "POST", "/api/read", ck, `{"ids":[3]}`, json)
	do(s, "POST", "/api/unread", ck, `{"ids":[3]}`, json)
	do(s, "POST", "/api/read", ck, `{"all":true}`, json)
	do(s, "GET", "/api/list?unread=1", ck, "", nil)
	do(s, "GET", "/api/count", ck, "", nil)
	want := []api.Op{api.OpNotifyRead, api.OpNotifyUnread, api.OpNotifyReadAll, api.OpNotifyList, api.OpNotifyCount}
	if len(*ops) != len(want) {
		t.Fatalf("ops %v", *ops)
	}
	for i := range want {
		if (*ops)[i] != want[i] {
			t.Fatalf("ops %v", *ops)
		}
	}
}

// The page reads the same catalog as the CLI.
func TestCatalogServed(t *testing.T) {
	s, link, _ := setup(t)
	u, _ := url.Parse(link)
	ck := do(s, "GET", u.RequestURI(), "", "", nil).Result().Cookies()[0].Value
	w := do(s, "GET", "/api/i18n/zh-CN", ck, "", nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"web.notify.title":"通知"`) {
		t.Fatalf("zh-CN catalog: %d %s", w.Code, w.Body.String()[:min(200, w.Body.Len())])
	}
	if w := do(s, "GET", "/api/i18n/xx", "", "", nil); w.Code == http.StatusOK {
		t.Fatal("catalog served without a session")
	}
}
