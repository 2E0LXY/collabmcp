package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func init() { readOnlyTools["fleet_project_health"] = true }

func healthCount(n int) *int { return &n }
func healthFixture(now time.Time) projectHealthFeed {
	f := projectHealthFeed{SchemaVersion: 1, GeneratedAt: now.Format(time.RFC3339), CollectionAt: now.Format(time.RFC3339), CollectionState: "complete"}
	for _, host := range projectHealthHosts {
		f.Hosts = append(f.Hosts, projectHealthHost{Host: host, SampleAt: now.Format(time.RFC3339), Telemetry: "current", Backup: "current", Fail2Ban: "active", Attention: healthCount(0), High: healthCount(0), Planned: healthCount(0), Verify: healthCount(0)})
	}
	return f
}
func healthJSON(t *testing.T, f projectHealthFeed) []byte {
	t.Helper()
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func TestProjectHealthPreflight(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	f := healthFixture(now)
	d := decodeProjectHealth(healthJSON(t, f), now)
	if d.Status != "current" || len(d.Hosts) != 7 || !d.AdvisoryOnly {
		t.Fatalf("current: %+v", d)
	}
	f.Hosts[0].High = healthCount(2)
	d = decodeProjectHealth(healthJSON(t, f), now)
	if d.Status != "review" || d.Hosts[0].Preflight != "review" || d.Hosts[1].Preflight != "current" {
		t.Fatalf("review: %+v", d)
	}
	f.Hosts[1].Backup = "stale"
	d = decodeProjectHealth(healthJSON(t, f), now)
	if d.Status != "hold for review" || d.Hosts[1].Preflight != "hold for review" {
		t.Fatalf("hold: %+v", d)
	}
	f = healthFixture(now)
	d = decodeProjectHealth(healthJSON(t, f), now.Add(11*time.Minute))
	if d.Status != "hold for review" || d.Hosts[0].Preflight != "hold for review" {
		t.Fatal("stale feed did not hold")
	}
	f = healthFixture(now)
	f.CollectionState = "degraded"
	if decodeProjectHealth(healthJSON(t, f), now).Status != "hold for review" {
		t.Fatal("degraded collection did not hold")
	}
	f = healthFixture(now)
	f.Hosts[0].SampleAt = now.Add(-time.Hour).Format(time.RFC3339)
	if decodeProjectHealth(healthJSON(t, f), now).Hosts[0].Preflight != "hold for review" {
		t.Fatal("old host sample did not hold")
	}
}
func TestProjectHealthRejectsMalformed(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	for _, mutate := range []func(*projectHealthFeed){
		func(f *projectHealthFeed) { f.SchemaVersion = 2 },
		func(f *projectHealthFeed) { f.Hosts[0].Host = "satworks" },
		func(f *projectHealthFeed) { f.Hosts[0].Host = f.Hosts[1].Host },
		func(f *projectHealthFeed) { f.Hosts[0].Attention = nil },
		func(f *projectHealthFeed) { f.Hosts[0].High = healthCount(65) },
		func(f *projectHealthFeed) { f.GeneratedAt = now.Add(time.Hour).Format(time.RFC3339) },
		func(f *projectHealthFeed) { f.Hosts = f.Hosts[:6] },
	} {
		f := healthFixture(now)
		mutate(&f)
		if d := decodeProjectHealth(healthJSON(t, f), now); d.Status != "unavailable" || len(d.Hosts) != 0 {
			t.Fatalf("invalid input accepted: %+v", d)
		}
	}
	b := healthJSON(t, healthFixture(now))
	b = append([]byte(`{"raw_log":"PRIVATE",`), b[1:]...)
	if d := decodeProjectHealth(b, now); d.Status != "unavailable" {
		t.Fatal("unknown fields accepted")
	}
	if d := decodeProjectHealth(append(healthJSON(t, healthFixture(now)), []byte("{}")...), now); d.Status != "unavailable" {
		t.Fatal("trailing JSON accepted")
	}
	path := filepath.Join(t.TempDir(), "health.json")
	if d := readProjectHealth(path, now, false); d.Status != "unavailable" {
		t.Fatal("missing feed trusted")
	}
	if err := os.WriteFile(path, healthJSON(t, healthFixture(now)), 0640); err != nil {
		t.Fatal(err)
	}
	if d := readProjectHealth(path, now, false); d.Status != "current" {
		t.Fatal("fixture not read")
	}
	link := path + ".link"
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if d := readProjectHealth(link, now, false); d.Status != "unavailable" {
		t.Fatal("symlink trusted")
	}
}
func TestProjectHealthPrivatePage(t *testing.T) {
	_, _, ad, mux := webEnv(t)
	req := httptest.NewRequest("GET", "/admin/project-health", nil)
	if got := doReq(mux, req); got.Code != http.StatusSeeOther || got.Header().Get("Location") != "/admin" {
		t.Fatalf("anonymous status %d", got.Code)
	}
	login := httptest.NewRecorder()
	ad.newSession(login)
	req = httptest.NewRequest("GET", "/admin/project-health", nil)
	for _, c := range login.Result().Cookies() {
		req.AddCookie(c)
	}
	now := time.Now().UTC().Truncate(time.Second)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ad.serveProjectHealth(w, r, func() projectHealthOut { return decodeProjectHealth(healthJSON(t, healthFixture(now)), now) })
	})
	got := doReq(h, req)
	if got.Code != 200 || !strings.Contains(got.Body.String(), "Fleet project health") || !strings.Contains(got.Body.String(), "host-49-25") || !strings.Contains(got.Body.String(), "Check now</dt><dd>0") || got.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("private page: %d %s", got.Code, got.Body.String())
	}
}

func TestFleetProjectHealthMCPGate(t *testing.T) {
	a, _ := testApp(t)
	h := mcpStack(a)
	tok := mkToken(t, a, "claude")
	res := callTool(t, h, tok, "fleet_project_health", map[string]any{})
	result, ok := res["result"].(map[string]any)
	if !ok || result["isError"] == true {
		t.Fatalf("read-only health tool failed: %v", res)
	}
	if a.whoami("claude").FleetHealth == nil {
		t.Fatal("enabled identity lacks health")
	}
	_ = setSetting(a.db, "paused", "1")
	if a.whoami("claude").FleetHealth != nil {
		t.Fatal("paused identity received feed")
	}
	res = callTool(t, h, tok, "fleet_project_health", map[string]any{})
	result, _ = res["result"].(map[string]any)
	if result == nil || result["isError"] != true {
		t.Fatalf("paused tool accepted: %v", res)
	}
	_ = setSetting(a.db, "paused", "0")
	_, _ = a.db.Exec("UPDATE agents SET enabled=0 WHERE name='claude'")
	if a.whoami("claude").FleetHealth != nil {
		t.Fatal("disabled identity received feed")
	}
	if _, err := a.gate(ctxAs("claude"), "fleet_project_health"); err == nil {
		t.Fatal("disabled tool accepted")
	}
}
