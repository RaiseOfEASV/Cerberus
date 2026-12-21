package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"
)

// Pentest finding 3: when Keycloak refuses vuln-api (it did after the
// 26.8.2 admin API audience change), the user lists must fail cleanly with
// 503 and a clear message, not a bare 500.

func TestAssigneesDirectoryDown503(t *testing.T) {
	hs := newHarness(t)
	hs.deps.Dir = &fakeDir{err: errors.New("keycloak: unauthorized")}
	hs.rebuild()
	for _, u := range []struct {
		name string
		w    func() int
	}{
		{"developer", func() int { return hs.do(uDev, "GET", "/api/assignees", nil).Code }},
		{"analyst", func() int { return hs.do(uAnalyst, "GET", "/api/assignees", nil).Code }},
	} {
		if got := u.w(); got != http.StatusServiceUnavailable {
			t.Fatalf("%s: got %d, want 503", u.name, got)
		}
	}
	w := hs.do(uDev, "GET", "/api/assignees", nil)
	var body map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if body["error"] != "user directory unavailable" {
		t.Fatalf("error message: %q", body["error"])
	}
}

func TestUsersDirectoryDown503(t *testing.T) {
	hs := newHarness(t)
	fu := withUsers(hs)
	fu.err = errors.New("keycloak: unauthorized")
	if w := hs.do(uPM, "GET", "/api/users", nil); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("list users: got %d, want 503", w.Code)
	}
	if w := hs.do(uPM, "PUT", "/api/users/"+uDev.Sub+"/role", map[string]string{"role": "analyst"}); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("set role: got %d, want 503", w.Code)
	}
	if len(fu.calls) != 0 {
		t.Fatalf("role must not change while the directory is down: %v", fu.calls)
	}
}
