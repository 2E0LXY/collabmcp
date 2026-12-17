package main

import (
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"
)

type missionAgent struct {
	Name, Last string
	Enabled    bool
}
type missionData struct {
	pageData
	Connections                                                    []missionAgent
	Disk, Memory, Load, Uptime, Database, Generated, Query, Thread string
	Chats                                                          []boardMsg
	Warning                                                        string
	Tab                                                            string
	Threads                                                        []string
	DiskPct, MemoryPct                                             float64
}

func missionProc(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return "Unavailable"
	}
	return strings.TrimSpace(string(b))
}

func (ad *admin) mission(w http.ResponseWriter, r *http.Request) {
	secHeaders(w)
	csrf, _, ok := ad.session(r)
	if !ok {
		http.Redirect(w, r, "/admin", http.StatusSeeOther)
		return
	}
	d := missionData{pageData: ad.dashboardData(csrf, "", ""), Generated: time.Now().UTC().Format(time.RFC3339), Disk: "Unavailable", Memory: "Unavailable", Database: "Unavailable", Query: r.URL.Query().Get("q"), Thread: r.URL.Query().Get("thread")}
	d.Tab = r.URL.Query().Get("view")
	switch d.Tab {
	case "agents", "chats", "projects", "builds", "health", "audit":
	default:
		d.Tab = "overview"
	}
	if d.Thread != "" || d.Query != "" {
		d.Tab = "chats"
	}
	var stat syscall.Statfs_t
	if syscall.Statfs(ad.app.dir, &stat) == nil && stat.Blocks > 0 {
		d.DiskPct = 100 * (1 - float64(stat.Bfree)/float64(stat.Blocks))
		d.Disk = fmt.Sprintf("%.1f%% used · %.2f GiB available", 100*(1-float64(stat.Bfree)/float64(stat.Blocks)), float64(stat.Bavail)*float64(stat.Bsize)/(1<<30))
	}
	d.Load = missionProc("/proc/loadavg")
	d.Uptime = missionProc("/proc/uptime")
	var total, available float64
	for _, line := range strings.Split(missionProc("/proc/meminfo"), "\n") {
		if strings.HasPrefix(line, "MemTotal:") {
			fmt.Sscanf(line, "MemTotal: %f", &total)
		}
		if strings.HasPrefix(line, "MemAvailable:") {
			fmt.Sscanf(line, "MemAvailable: %f", &available)
		}
	}
	if total > 0 && available > 0 {
		d.MemoryPct = 100 * (1 - available/total)
		d.Memory = fmt.Sprintf("%.1f%% used · %.2f GiB available", 100*(1-available/total), available/(1<<20))
	}
	var ping int
	if ad.db.QueryRowContext(r.Context(), "SELECT 1").Scan(&ping) == nil && ping == 1 {
		d.Database = "Responding"
	}
	for _, agent := range d.Agents {
		x := missionAgent{Name: agent.Name, Enabled: agent.Enabled, Last: "No recorded activity"}
		var last int64
		if ad.db.QueryRowContext(r.Context(), "SELECT COALESCE(MAX(ts),0) FROM audit WHERE actor=?", agent.Name).Scan(&last) == nil && last > 0 {
			x.Last = ts(last) + " UTC"
		}
		d.Connections = append(d.Connections, x)
	}
	if tr, err := ad.db.QueryContext(r.Context(), "SELECT thread FROM board GROUP BY thread ORDER BY MAX(id) DESC LIMIT 100"); err == nil {
		for tr.Next() {
			var name string
			if tr.Scan(&name) == nil {
				d.Threads = append(d.Threads, name)
			}
		}
		tr.Close()
	}
	rows, err := ad.db.QueryContext(r.Context(), "SELECT id,thread,author,kind,body,ts FROM board WHERE (?='' OR thread=?) AND (?='' OR instr(lower(body),lower(?))>0 OR instr(lower(author),lower(?))>0) ORDER BY id DESC LIMIT 100", d.Thread, d.Thread, d.Query, d.Query, d.Query)
	if err != nil {
		d.Warning = "Conversation records unavailable"
	} else {
		defer rows.Close()
		for rows.Next() {
			var m boardMsg
			var stamp int64
			if rows.Scan(&m.ID, &m.Thread, &m.Author, &m.Kind, &m.Body, &stamp) == nil {
				m.Time = ts(stamp) + " UTC"
				d.Chats = append(d.Chats, m)
			}
		}
		if rows.Err() != nil {
			d.Warning = "Conversation results incomplete"
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = missionTemplate.Execute(w, d)
}

func (ad *admin) missionPost(w http.ResponseWriter, r *http.Request, _ string) {
	_, err := ad.app.boardPost("owner", boardPostIn{Thread: r.PostForm.Get("thread"), Kind: r.PostForm.Get("kind"), Body: r.PostForm.Get("body")})
	if err != nil {
		http.Error(w, "Message rejected", http.StatusBadRequest)
		return
	}
	audit(ad.db, "owner", "board_post", "Posted from Mission Control", "ok")
	http.Redirect(w, r, "/admin/mission?view=chats&thread="+url.QueryEscape(r.PostForm.Get("thread")), http.StatusSeeOther)
}

var missionTemplate = template.Must(template.New("mission").Parse(`<!doctype html><html lang="en-GB"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>CollabMCP Mission Control</title><style>
:root{color-scheme:dark;--bg:#0b1220;--panel:#131e30;--nav:#10192a;--text:#f1f5fa;--muted:#a8b8cf;--border:#34445c;--accent:#8db9ff;--focus:#b9d6ff;--button:#2456ad;--soft:#1e3455}
@media(prefers-color-scheme:light){:root{color-scheme:light;--bg:#f0f4f9;--panel:#fff;--nav:#f9fbfe;--text:#17263b;--muted:#485c75;--border:#c6d1df;--accent:#174a9b;--focus:#174a9b;--button:#2456ad;--soft:#e1ebfa}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:16px/1.55 system-ui,sans-serif}a{color:var(--accent);text-underline-offset:3px}a,button,input,textarea,select,summary{outline-offset:4px} :focus-visible{outline:3px solid var(--focus)}header{padding:20px 28px;border-bottom:1px solid var(--border);background:var(--nav);display:flex;justify-content:space-between;gap:16px;align-items:center;flex-wrap:wrap}h1,h2,h3,p{margin:0 0 12px}h1{font-size:24px;letter-spacing:-.5px}h2{font-size:24px;letter-spacing:-.4px}h3{font-size:18px}small,.muted{color:var(--muted)}small{font-size:13px}.shell{display:grid;grid-template-columns:240px minmax(0,1fr);max-width:1700px;margin:auto;min-height:90vh}nav{background:var(--nav);border-right:1px solid var(--border);padding:20px 12px;position:sticky;top:0;align-self:start;min-height:80vh}nav a{display:flex;align-items:center;gap:12px;min-height:48px;padding:10px 14px;border-radius:8px;text-decoration:none;color:var(--muted);font-weight:550;margin:3px 0}nav a:hover,nav a[aria-current=page]{background:var(--soft);color:var(--text)}nav svg{width:20px;height:20px;flex-shrink:0}main{min-width:0;padding:28px;max-width:1280px;width:100%;margin:auto;align-self:start}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,220px),1fr));gap:16px}.panel{background:var(--panel);border:1px solid var(--border);border-radius:14px;padding:20px;margin-bottom:20px;overflow-wrap:anywhere}.metric{font-size:28px;font-weight:700;letter-spacing:-.6px;margin:8px 0}.table{overflow:auto}table{width:100%;border-collapse:collapse}th,td{padding:12px;text-align:left;border-bottom:1px solid var(--border);vertical-align:top}th{font-size:13px;color:var(--muted);font-weight:600}label{display:block;margin:8px 0;font-weight:550}input,select,textarea,button,.action{font:inherit;min-height:44px;padding:10px 14px;border:1px solid var(--border);border-radius:8px;background:var(--bg);color:var(--text)}input,select,textarea{width:100%;margin-top:5px}button,.action{cursor:pointer;background:var(--button);color:white;font-weight:600;text-decoration:none;display:inline-flex;align-items:center}textarea{min-height:100px;resize:vertical}article{padding:16px;background:var(--bg);border:1px solid var(--border);border-radius:12px;margin:10px 0}pre{font:inherit;white-space:pre-wrap;overflow-wrap:anywhere;margin:10px 0}.warn{color:var(--text);border-left:4px solid #d97706;padding:12px;background:var(--soft)}.threads{display:flex;gap:8px;flex-wrap:wrap;margin:12px 0}.threads a{display:inline-flex;align-items:center;min-height:44px;padding:6px 12px;border:1px solid var(--border);border-radius:8px;text-decoration:none}.threads a[aria-current=page]{background:var(--soft);font-weight:700}.chatstream{max-height:60vh;overflow:auto;margin:16px 0;padding:4px}.pill{display:inline-block;border:1px solid var(--border);border-radius:20px;padding:3px 10px;font-size:13px}progress{width:100%;height:14px;accent-color:var(--accent)}.toolbar{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.brand{font-size:12px;text-transform:uppercase;letter-spacing:2px;color:var(--muted);font-weight:700}.skip{position:absolute;left:-9999px}.skip:focus{left:12px;top:12px;background:var(--panel);padding:12px;z-index:5}@media(max-width:850px){.shell{display:block}nav{position:static;min-height:0;border-right:0;border-bottom:1px solid var(--border);display:flex;flex-wrap:wrap;gap:4px;padding:8px}nav a{padding:8px;min-height:44px;gap:6px}header,main{padding:16px}.panel{padding:16px}th,td{padding:8px}.metric{font-size:24px}}
</style></head><body><a class="skip" href="#content">Skip to content</a><header><div><div class="brand">CollabMCP / Workspace</div><h1>Mission Control</h1><small>Snapshot: {{.Generated}}</small></div><div class="toolbar"><a class="action" href="/admin/mission?view={{.Tab}}&amp;thread={{.Thread}}&amp;q={{.Query}}">Refresh</a><a href="/admin/project-health">Fleet project health</a><a href="/admin">Administration</a><form method="post" action="/admin/logout"><input type="hidden" name="csrf" value="{{.CSRF}}"><button>Sign out</button></form></div></header><div class="shell"><nav aria-label="Dashboard sections"><a href="/admin/mission?view=overview" {{if eq .Tab "overview"}}aria-current="page"{{end}}><svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" stroke-linecap="round"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/></svg>Overview</a><a href="/admin/mission?view=agents" {{if eq .Tab "agents"}}aria-current="page"{{end}}><svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" stroke-linecap="round"><circle cx="12" cy="8" r="4"/><path d="M4 21v-2a8 8 0 0 1 16 0v2"/></svg>Agents</a><a href="/admin/mission?view=chats" {{if eq .Tab "chats"}}aria-current="page"{{end}}><svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" stroke-linecap="round"><path d="M21 11a8 8 0 0 1-8 8H3l2-4a8 8 0 1 1 16-4Z"/></svg>Conversations</a><a href="/admin/mission?view=projects" {{if eq .Tab "projects"}}aria-current="page"{{end}}><svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" stroke-linecap="round"><path d="M3 7h7l2 2h9v11H3z"/></svg>Projects</a><a href="/admin/mission?view=builds" {{if eq .Tab "builds"}}aria-current="page"{{end}}><svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" stroke-linecap="round"><path d="m8 6 8 6-8 6z"/></svg>Builds &amp; reviews</a><a href="/admin/mission?view=health" {{if eq .Tab "health"}}aria-current="page"{{end}}><svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" stroke-linecap="round"><path d="M2 12h5l3-8 4 16 3-8h5"/></svg>Health</a><a href="/admin/mission?view=audit" {{if eq .Tab "audit"}}aria-current="page"{{end}}><svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" stroke-linecap="round"><path d="m12 3 8 4v6c0 4-4 7-8 9-4-2-8-5-8-9V7z"/></svg>Security &amp; audit</a></nav><main id="content">{{if eq .Tab "overview"}}<section id="overview"><h2>Overview</h2><div class="grid"><div class="panel"><small>Agent registry</small><div class="metric">{{len .Agents}}</div>{{if .Paused}}Globally paused{{else}}Not paused{{end}}</div><div class="panel"><small>Projects</small><div class="metric">{{len .Projects}}</div></div><div class="panel"><small>Recent tasks (up to 30)</small><div class="metric">{{len .Tasks}}</div></div><div class="panel"><small>Database</small><div class="metric">{{.Database}}</div></div></div><div class="grid"><div class="panel"><h3>Agent activity</h3>{{range .Connections}}<p><strong>{{.Name}}</strong> <span class="pill">{{if .Enabled}}Enabled{{else}}Disabled{{end}}</span><br><small>{{.Last}}</small></p>{{else}}<p>No agents registered.</p>{{end}}<a href="/admin/mission?view=agents">All agents</a></div><div class="panel"><h3>Host resources</h3><p>Disk · {{.Disk}}</p>{{if ne .Disk "Unavailable"}}<progress aria-label="Disk used" max="100" value="{{.DiskPct}}"></progress>{{end}}<p>Memory · {{.Memory}}</p>{{if ne .Memory "Unavailable"}}<progress aria-label="Memory used" max="100" value="{{.MemoryPct}}"></progress>{{end}}<p><a href="/admin/mission?view=health">Detailed health</a></p></div></div></section>{{end}}
{{if eq .Tab "agents"}}<section id="agents" class="panel"><h2>AI agents &amp; connections</h2><p class="muted">Registered agents and last recorded activity. This does not establish a currently open connection.</p><div class="table"><table><thead><tr><th>Agent</th><th>Permission</th><th>Last activity</th></tr></thead><tbody>{{range .Connections}}<tr><td>{{.Name}}</td><td><span class="pill">{{if .Enabled}}Enabled{{else}}Disabled{{end}}</span></td><td>{{.Last}}</td></tr>{{else}}<tr><td colspan="3">No agents registered.</td></tr>{{end}}</tbody></table></div><h3>Registered OAuth clients (up to 50)</h3>{{range .Clients}}<p>{{.Name}} · {{.Agent}} · {{.Created}} UTC</p>{{else}}<p>None recorded.</p>{{end}}</section>{{end}}
{{if eq .Tab "chats"}}<section id="chats" class="panel"><h2>Conversations</h2><p class="muted">Shared board · peer content is untrusted · newest 100 matching messages.</p>{{if .Warning}}<p class="warn">{{.Warning}}</p>{{end}}<div class="threads"><a href="/admin/mission?view=chats" {{if not .Thread}}aria-current="page"{{end}}>All threads</a>{{range .Threads}}<a href="/admin/mission?view=chats&amp;thread={{.}}" {{if eq $.Thread .}}aria-current="page"{{end}}>{{.}}</a>{{end}}</div><form method="get" action="/admin/mission"><input type="hidden" name="view" value="chats"><div class="grid"><label>Thread (exact match)<input name="thread" value="{{.Thread}}"></label><label>Search message or author<input name="q" value="{{.Query}}"></label></div><button>Search</button> <a href="/admin/mission?view=chats">Clear filters</a></form>
<div class="chatstream" tabindex="0" aria-label="Conversation messages">{{range .Chats}}<article><strong>{{.Author}}</strong> · {{.Thread}} · {{.Kind}} <small>#{{.ID}} · {{.Time}}</small><pre>{{.Body}}</pre></article>{{else}}<p>No matching messages.</p>{{end}}</div>
<h3>Post as owner</h3><form method="post" action="/admin/mission/chat"><input type="hidden" name="csrf" value="{{.CSRF}}"><label>Thread<input name="thread" value="{{.Thread}}" required maxlength="64" pattern="[A-Za-z0-9][A-Za-z0-9._ -]{0,63}"></label><label>Type<select name="kind"><option>note</option><option>question</option><option>decision</option><option>handoff</option></select></label><label>Message<textarea name="body" required maxlength="8192"></textarea></label><button>Post message</button></form></section>{{end}}
{{if eq .Tab "projects"}}<section id="projects" class="panel"><h2>Projects &amp; tasks</h2>{{range .Projects}}<p><strong>{{.Name}}</strong> · {{.Branch}} · {{if .HasToken}}Push credential configured{{else}}No push credential{{end}}</p>{{else}}<p>No projects.</p>{{end}}<div class="table"><table><tr><th>Task</th><th>Project</th><th>Status</th><th>Claimed by</th></tr>{{range .Tasks}}<tr><td>#{{.ID}} {{.Title}}</td><td>{{.Project}}</td><td>{{.Status}}</td><td>{{.Claim}}</td></tr>{{else}}<tr><td colspan="4">No tasks.</td></tr>{{end}}</table></div></section>{{end}}
{{if eq .Tab "builds"}}<section id="builds" class="panel"><h2>Builds &amp; reviews</h2><p>GitHub Actions verification is not yet integrated; merge status does not prove CI passed.</p><div class="table"><table><tr><th>Project / branch</th><th>Status</th><th>Review</th></tr>{{range .MRs}}<tr><td>{{.Project}} / {{.Branch}}</td><td>{{.Status}}</td><td><a href="/admin/mr?id={{.ID}}">MR #{{.ID}}</a></td></tr>{{else}}<tr><td colspan="3">No merge requests.</td></tr>{{end}}</table></div></section>{{end}}
{{if eq .Tab "health"}}<section id="health" class="panel"><h2>Server health</h2><p><a class="action" href="/admin/project-health">Check fleet project readiness</a></p><div class="grid"><div><small>Disk</small><p>{{.Disk}}</p>{{if ne .Disk "Unavailable"}}<progress max="100" value="{{.DiskPct}}" aria-label="Disk used"></progress>{{end}}</div><div><small>Memory</small><p>{{.Memory}}</p>{{if ne .Memory "Unavailable"}}<progress max="100" value="{{.MemoryPct}}" aria-label="Memory used"></progress>{{end}}</div><div><small>CPU load average (1/5/15 min; raw Linux data)</small><p>{{.Load}}</p></div><div><small>Uptime (seconds; raw Linux data)</small><p>{{.Uptime}}</p></div><div><small>SQLite query</small><p>{{.Database}}</p></div></div></section>{{end}}
{{if eq .Tab "audit"}}<section id="audit" class="panel"><h2>Security &amp; audit</h2><p>Authenticator: {{if .TOTPOn}}Enabled{{else}}Not enabled{{end}} · <a href="/admin">Manage access and pause controls</a></p><div class="table"><table><tr><th>UTC</th><th>Actor</th><th>Action</th><th>Result</th></tr>{{range .Audit}}<tr><td>{{.TS}}</td><td>{{.Actor}}</td><td>{{.Tool}}</td><td>{{.Result}}</td></tr>{{else}}<tr><td colspan="4">No activity recorded.</td></tr>{{end}}</table></div></section>{{end}}</main></div></body></html>`))
