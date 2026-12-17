package main

import (
	"bytes"
	"encoding/json"
	"html/template"
	"io"
	"net/http"
	"os"
	"syscall"
	"time"
)

const projectHealthPath = "/var/lib/fleet-project-gate/health.json"
const projectHealthMax = 16 << 10

var projectHealthHosts = [...]string{"2e0lxy", "adsb", "blake", "koden", "theloxleys", "gb3hx", "host-49-25"}

// Only the fixed, aggregate project-readiness schema is accepted. No addresses,
// source logs, credentials, arbitrary notes or executable content are included.
type projectHealthHost struct {
	Host      string `json:"host"`
	SampleAt  string `json:"sample_at"`
	Telemetry string `json:"telemetry"`
	Backup    string `json:"backup"`
	Fail2Ban  string `json:"fail2ban"`
	Attention *int   `json:"attention"`
	High      *int   `json:"high"`
	Planned   *int   `json:"planned"`
	Verify    *int   `json:"verify"`
}
type projectHealthFeed struct {
	SchemaVersion   int                 `json:"schema_version"`
	GeneratedAt     string              `json:"generated_at"`
	CollectionAt    string              `json:"collection_at"`
	CollectionState string              `json:"collection_state"`
	Hosts           []projectHealthHost `json:"hosts"`
}
type projectHealthRow struct {
	projectHealthHost
	Preflight string `json:"preflight"`
}
type projectHealthOut struct {
	Status          string             `json:"status"`
	Message         string             `json:"message"`
	AdvisoryOnly    bool               `json:"advisory_only"`
	GeneratedAt     string             `json:"generated_at"`
	CollectionAt    string             `json:"collection_at"`
	CollectionState string             `json:"collection_state"`
	Hosts           []projectHealthRow `json:"hosts"`
	Dashboard       string             `json:"dashboard"`
}

func unavailableProjectHealth() projectHealthOut {
	return projectHealthOut{
		Status: "unavailable", Message: "Fleet health unavailable. Continue offline work; review the affected server with the operator before live deployment.",
		AdvisoryOnly: true, Hosts: []projectHealthRow{}, Dashboard: "https://theloxleys.uk/fleet-ai/hardening",
	}
}
func projectHealthStamp(v string, base time.Time, allowBlank bool) (time.Time, bool) {
	if v == "" && allowBlank {
		return time.Time{}, true
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil || t.After(base.Add(2*time.Minute)) {
		return time.Time{}, false
	}
	_, offset := t.Zone()
	return t, offset == 0
}
func projectHealthOneOf(v string, options ...string) bool {
	for _, option := range options {
		if v == option {
			return true
		}
	}
	return false
}
func projectHealthCount(v *int) bool { return v != nil && *v >= 0 && *v <= 64 }

func decodeProjectHealth(raw []byte, now time.Time) projectHealthOut {
	out := unavailableProjectHealth()
	if len(raw) > projectHealthMax {
		return out
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var f projectHealthFeed
	if err := dec.Decode(&f); err != nil {
		return out
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return out
	}
	if f.SchemaVersion != 1 || len(f.Hosts) != len(projectHealthHosts) ||
		!projectHealthOneOf(f.CollectionState, "complete", "degraded", "unavailable") {
		return out
	}
	created, ok := projectHealthStamp(f.GeneratedAt, now, false)
	if !ok {
		return out
	}
	collected, ok := projectHealthStamp(f.CollectionAt, created, true)
	if !ok || (f.CollectionState == "complete" && collected.IsZero()) {
		return out
	}
	byHost := map[string]projectHealthHost{}
	for _, h := range f.Hosts {
		if !projectHealthOneOf(h.Host, projectHealthHosts[:]...) || byHost[h.Host].Host != "" ||
			!projectHealthOneOf(h.Telemetry, "current", "stale", "unknown") ||
			!projectHealthOneOf(h.Backup, "current", "stale", "unknown") ||
			!projectHealthOneOf(h.Fail2Ban, "active", "review", "unknown") ||
			!projectHealthCount(h.Attention) || !projectHealthCount(h.High) ||
			!projectHealthCount(h.Planned) || !projectHealthCount(h.Verify) {
			return out
		}
		sample, ok := projectHealthStamp(h.SampleAt, created, true)
		if !ok || (h.Telemetry == "current" && sample.IsZero()) {
			return out
		}
		byHost[h.Host] = h
	}
	out.GeneratedAt, out.CollectionAt, out.CollectionState = f.GeneratedAt, f.CollectionAt, f.CollectionState
	globalHold := f.CollectionState != "complete" || collected.IsZero() || now.Sub(created) > 10*time.Minute || now.Sub(collected) > 45*time.Minute
	out.Status = "current"
	out.Message = "Observations are current. Still verify the target, project tests, rollback plan and operator approval before live deployment."
	for _, name := range projectHealthHosts {
		h := byHost[name]
		sample, _ := projectHealthStamp(h.SampleAt, created, true)
		decision := "current"
		if globalHold || h.Telemetry != "current" || sample.IsZero() || now.Sub(sample) > 45*time.Minute || h.Backup != "current" || h.Fail2Ban != "active" || *h.Attention > 0 {
			decision = "hold for review"
		} else if *h.High+*h.Planned+*h.Verify > 0 {
			decision = "review"
		}
		if decision == "hold for review" {
			out.Status = "hold for review"
		} else if decision == "review" && out.Status == "current" {
			out.Status = "review"
		}
		out.Hosts = append(out.Hosts, projectHealthRow{projectHealthHost: h, Preflight: decision})
	}
	if out.Status == "hold for review" {
		out.Message = "Health incomplete, stale or protection needs attention on one or more servers. Continue safe offline work; resolve the affected server with the operator before live deployment."
	} else if out.Status == "review" {
		out.Message = "Review the target server's findings before live deployment. Offline development and tests can continue."
	}
	return out
}

// The production path is root-owned and CollabMCP can read but not alter it.
// No networking or privileged execution occurs here.
func readProjectHealth(path string, now time.Time, requireRoot bool) projectHealthOut {
	bad := unavailableProjectHealth()
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > projectHealthMax {
		return bad
	}
	if requireRoot {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || info.Mode().Perm() != 0640 {
			return bad
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return bad
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return bad
	}
	b, err := io.ReadAll(io.LimitReader(f, projectHealthMax+1))
	if err != nil {
		return bad
	}
	return decodeProjectHealth(b, now)
}

func fleetProjectHealth() projectHealthOut {
	return readProjectHealth(projectHealthPath, time.Now().UTC(), true)
}

var projectHealthTemplate = template.Must(template.New("fleet-health").Parse(`<!doctype html>
<html lang="en-GB"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Fleet project health · CollabMCP</title>
<style>
:root{color-scheme:light;--ink:#142638;--muted:#41556a;--line:#cbd6df;--bg:#f4f7fa;--blue:#1e3a5f}
*{box-sizing:border-box}body{font:16px/1.5 system-ui,sans-serif;background:var(--bg);color:var(--ink);margin:0}
main{max-width:72rem;margin:0 auto;padding:1.25rem 1rem 3rem}nav{display:flex;flex-wrap:wrap;gap:.5rem;margin-bottom:1.5rem}nav a,.link{display:inline-flex;align-items:center;min-height:44px;padding:.5rem .8rem;color:#16487a;background:#fff;border:1px solid var(--line);border-radius:.5rem;text-decoration:none;font-weight:600}a:hover{text-decoration:underline}a:focus-visible,summary:focus-visible{outline:3px solid #155da0;outline-offset:3px}
h1{font-size:clamp(1.7rem,5vw,2.4rem);line-height:1.15;margin:0 0 .45rem}h2{font-size:1.25rem;margin:0 0 .55rem}h3{margin:0;font-size:1.15rem}.muted{color:var(--muted)}.summary,.card{background:#fff;border:1px solid var(--line);border-radius:.75rem;padding:1rem}.summary{border-left:5px solid var(--blue);margin:1rem 0}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,290px),1fr));gap:.8rem}.top{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:.5rem}.state{display:inline-block;font-size:.875rem;font-weight:700;border-radius:.3rem;padding:.2rem .5rem;background:#e1e9f2;color:#153656}.state[data-state="hold for review"]{background:#fce8e7;color:#8e211d}.state[data-state="review"]{background:#fff0cb;color:#744700}.state[data-state="current"]{background:#dcefe7;color:#164d32}dl{display:grid;grid-template-columns:1fr auto;gap:.35rem .6rem;margin:1rem 0}dt{color:var(--muted)}dd{margin:0;text-align:right;overflow-wrap:anywhere}details{margin:1rem 0;padding:.9rem;background:#fff;border:1px solid var(--line);border-radius:.5rem}summary{font-weight:700;cursor:pointer;padding:.25rem 0;min-height:44px;display:list-item}.small{font-size:.88rem}
</style></head><body><main><nav aria-label="Main navigation"><a href="/admin">CollabMCP overview</a><a href="/admin/mission">Mission Control</a><a href="/admin/threats">Threat Intelligence</a></nav>
<h1>Fleet project health</h1><p class="muted">Read-only preflight for projects on the monitored VPSs.</p>
<section class="summary" aria-label="Fleet health summary"><div class="top"><h2>Deployment review</h2><span class="state" data-state="{{.Status}}">{{.Status}}</span></div><p>{{.Message}}</p>
{{if .GeneratedAt}}<p class="small muted">Feed: {{.GeneratedAt}} · Collection: {{.CollectionState}} · Last complete: {{.CollectionAt}}</p>{{end}}
<a class="link" href="{{.Dashboard}}">Open Fleet AI security action plan</a></section>
{{if .Hosts}}<section aria-label="Server readiness" class="grid">{{range .Hosts}}<article class="card"><div class="top"><h3>{{.Host}}</h3><span class="state" data-state="{{.Preflight}}">{{.Preflight}}</span></div><dl><dt>Telemetry</dt><dd>{{.Telemetry}}</dd><dt>Firewall backup</dt><dd>{{.Backup}}</dd><dt>Fail2Ban</dt><dd>{{.Fail2Ban}}</dd><dt>Check now</dt><dd>{{.Attention}}</dd><dt>High priority</dt><dd>{{.High}}</dd><dt>Plan maintenance</dt><dd>{{.Planned}}</dd><dt>Verify evidence</dt><dd>{{.Verify}}</dd></dl><p class="small muted">Sample: {{.SampleAt}}</p></article>{{end}}</section>{{end}}
<details><summary>How the Harness preflight works</summary><p>Before a live VPS deployment, inspect the target host and refresh this page. A current status is not proof of safety or approval. Review means inspect the target's findings; hold for review means the data or protection needs attention. Offline coding and isolated tests may continue. Always use project locks, tests, rollback planning and existing human approval. The feed cannot execute firewall changes, restart services or contact agents.</p></details>
<p class="small muted">Satworks is excluded. Only aggregate health and review counts are displayed; no threat source addresses or logs are shared.</p></main></body></html>`))

func (ad *admin) projectHealthPage(w http.ResponseWriter, r *http.Request) {
	ad.serveProjectHealth(w, r, fleetProjectHealth)
}
func (ad *admin) serveProjectHealth(w http.ResponseWriter, r *http.Request, view func() projectHealthOut) {
	secHeaders(w)
	w.Header().Set("Cache-Control", "no-store")
	if _, _, ok := ad.session(r); !ok {
		http.Redirect(w, r, "/admin", http.StatusSeeOther)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	_ = projectHealthTemplate.Execute(w, view())
}
