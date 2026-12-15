package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestThreatDashboardRequiresSession(t *testing.T) {
	_, _, ad, mux := webEnv(t)
	r := doReq(mux, httptest.NewRequest("GET", "/admin/threats", nil))
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/admin" {
		t.Fatalf("unauthenticated threat route: %d", r.Code)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "dashboard.html")
	if err := os.WriteFile(path, []byte("<h1>Private threat report</h1>"), 0600); err != nil {
		t.Fatal(err)
	}
	login := httptest.NewRecorder()
	ad.newSession(login)
	req := httptest.NewRequest("GET", "/admin/threats", nil)
	for _, c := range login.Result().Cookies() {
		req.AddCookie(c)
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ad.serveThreatDashboard(w, r, path)
	})
	got := doReq(h, req)
	if got.Code != 200 || !strings.Contains(got.Body.String(), "Private threat report") {
		t.Fatalf("authenticated report: %d %s", got.Code, got.Body)
	}
	if got.Header().Get("Cache-Control") != "no-store" || !strings.Contains(got.Header().Get("Content-Security-Policy"), "sandbox") {
		t.Fatal("missing privacy headers")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if got := doReq(h, req); got.Code != 503 {
		t.Fatalf("missing report: %d", got.Code)
	}
}
