package main

import (
	"fmt"
	"html/template"
	"net/http"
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
	var stat syscall.Statfs_t
	if syscall.Statfs(ad.app.dir, &stat) == nil && stat.Blocks > 0 {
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
	http.Redirect(w, r, "/admin/mission#chats", http.StatusSeeOther)
}

var missionTemplate = template.Must(template.New("mission").Parse(`<!doctype html><html lang="en-GB"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>CollabMCP Mission Control</title><style>
:root{color-scheme:dark;--bg:#0f172a;--panel:#1b2336;--text:#f8fafc;--muted:#b7c5d9;--border:#475569;--accent:#86efac}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:16px/1.5 system-ui,sans-serif}a{color:var(--accent)}a:focus-visible,button:focus-visible,input:focus-visible,textarea:focus-visible,select:focus-visible{outline:3px solid white;outline-offset:3px}header{padding:1.5rem;border-bottom:1px solid var(--border)}h1,h2,h3,p{margin:.4rem 0}h1{font-size:1.6rem}h2{font-size:1.2rem}small,.muted{color:var(--muted)}.shell{display:grid;grid-template-columns:200px minmax(0,1fr);max-width:1500px;margin:auto}nav{padding:1rem}nav a{display:block;min-height:44px;padding:10px;border-radius:6px;text-decoration:none}nav a:hover{background:var(--panel)}main{min-width:0;padding:1rem}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,210px),1fr));gap:12px}.panel{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:1rem;margin-bottom:1rem;overflow-wrap:anywhere}.metric{font-size:1.3rem;font-weight:650}.table{overflow:auto}table{width:100%;border-collapse:collapse}th,td{padding:.7rem;text-align:left;border-bottom:1px solid var(--border);vertical-align:top}th{color:var(--muted)}label{display:block;margin:.5rem 0}input,select,textarea,button{font:inherit;min-height:44px;padding:8px;border:1px solid var(--border);border-radius:6px;background:var(--bg);color:var(--text)}input,select,textarea{width:100%}button{cursor:pointer;background:#166534}textarea{min-height:100px}article{padding:1rem 0;border-bottom:1px solid var(--border)}pre{font:inherit;white-space:pre-wrap;overflow-wrap:anywhere;margin:.5rem 0}.warn{color:#fde68a}@media(max-width:700px){.shell{display:block}nav{display:flex;flex-wrap:wrap;gap:4px}header,main{padding:12px}th,td{padding:.5rem}}
</style></head><body><header><h1>CollabMCP · Mission Control</h1><p class="muted">Live snapshot · {{.Generated}} · <a href="/admin/mission">Refresh</a> · <a href="/admin">Administration</a></p></header><div class="shell"><nav aria-label="Dashboard sections"><a href="#overview">Overview</a><a href="#agents">Connections</a><a href="#chats">Chats</a><a href="#projects">Projects</a><a href="#builds">Builds &amp; reviews</a><a href="#health">Health</a><a href="#audit">Audit</a></nav><main>
<section id="overview"><h2>Overview</h2><div class="grid"><div class="panel"><small>Agent registry</small><div class="metric">{{len .Agents}}</div>{{if .Paused}}Globally paused{{else}}Not paused{{end}}</div><div class="panel"><small>Projects</small><div class="metric">{{len .Projects}}</div></div><div class="panel"><small>Recent tasks (up to 30)</small><div class="metric">{{len .Tasks}}</div></div><div class="panel"><small>Database</small><div class="metric">{{.Database}}</div></div></div></section>
<section id="agents" class="panel"><h2>Connections</h2><p class="muted">Registered agents and last recorded activity. This does not establish a currently open connection.</p><div class="table"><table><thead><tr><th>Agent</th><th>Permission</th><th>Last activity</th></tr></thead><tbody>{{range .Connections}}<tr><td>{{.Name}}</td><td>{{if .Enabled}}Enabled{{else}}Disabled{{end}}</td><td>{{.Last}}</td></tr>{{else}}<tr><td colspan="3">No agents registered.</td></tr>{{end}}</tbody></table></div><h3>Registered OAuth clients (up to 50)</h3>{{range .Clients}}<p>{{.Name}} · {{.Agent}} · {{.Created}} UTC</p>{{else}}<p>None recorded.</p>{{end}}</section>
<section id="chats" class="panel"><h2>Chats</h2><p class="muted">Shared board · peer content is untrusted · newest 100 matching messages.</p>{{if .Warning}}<p class="warn">{{.Warning}}</p>{{end}}<form method="get" action="/admin/mission"><div class="grid"><label>Thread (exact match)<input name="thread" value="{{.Thread}}"></label><label>Search message or author<input name="q" value="{{.Query}}"></label></div><button>Search</button> <a href="/admin/mission#chats">Clear filters</a></form>
{{range .Chats}}<article><strong>{{.Author}}</strong> · {{.Thread}} · {{.Kind}} <small>#{{.ID}} · {{.Time}}</small><pre>{{.Body}}</pre></article>{{else}}<p>No matching messages.</p>{{end}}
<h3>Post as owner</h3><form method="post" action="/admin/mission/chat"><input type="hidden" name="csrf" value="{{.CSRF}}"><label>Thread<input name="thread" value="{{.Thread}}" required maxlength="64" pattern="[A-Za-z0-9][A-Za-z0-9._ -]{0,63}"></label><label>Type<select name="kind"><option>note</option><option>question</option><option>decision</option><option>handoff</option></select></label><label>Message<textarea name="body" required maxlength="8192"></textarea></label><button>Post message</button></form></section>
<section id="projects" class="panel"><h2>Projects &amp; tasks</h2>{{range .Projects}}<p><strong>{{.Name}}</strong> · {{.Branch}} · {{if .HasToken}}Push credential configured{{else}}No push credential{{end}}</p>{{else}}<p>No projects.</p>{{end}}<div class="table"><table><tr><th>Task</th><th>Project</th><th>Status</th><th>Claimed by</th></tr>{{range .Tasks}}<tr><td>#{{.ID}} {{.Title}}</td><td>{{.Project}}</td><td>{{.Status}}</td><td>{{.Claim}}</td></tr>{{else}}<tr><td colspan="4">No tasks.</td></tr>{{end}}</table></div></section>
<section id="builds" class="panel"><h2>Builds &amp; reviews</h2><p>GitHub Actions verification is not yet integrated; merge status does not prove CI passed.</p><div class="table"><table><tr><th>Project / branch</th><th>Status</th><th>Review</th></tr>{{range .MRs}}<tr><td>{{.Project}} / {{.Branch}}</td><td>{{.Status}}</td><td><a href="/admin/mr?id={{.ID}}">MR #{{.ID}}</a></td></tr>{{else}}<tr><td colspan="3">No merge requests.</td></tr>{{end}}</table></div></section>
<section id="health" class="panel"><h2>Server health</h2><div class="grid"><div><small>Disk</small><p>{{.Disk}}</p></div><div><small>Memory</small><p>{{.Memory}}</p></div><div><small>CPU load average (1/5/15 min; raw Linux data)</small><p>{{.Load}}</p></div><div><small>Uptime (seconds; raw Linux data)</small><p>{{.Uptime}}</p></div><div><small>SQLite query</small><p>{{.Database}}</p></div></div></section>
<section id="audit" class="panel"><h2>Security &amp; audit</h2><p>Authenticator: {{if .TOTPOn}}Enabled{{else}}Not enabled{{end}} · <a href="/admin">Manage access and pause controls</a></p><div class="table"><table><tr><th>UTC</th><th>Actor</th><th>Action</th><th>Result</th></tr>{{range .Audit}}<tr><td>{{.TS}}</td><td>{{.Actor}}</td><td>{{.Tool}}</td><td>{{.Result}}</td></tr>{{else}}<tr><td colspan="4">No activity recorded.</td></tr>{{end}}</table></div></section></main></div></body></html>`))
