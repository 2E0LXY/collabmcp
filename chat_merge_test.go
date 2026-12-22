package main

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// openMR pushes a one-file branch by claude and opens a request for it.
func openMR(t *testing.T, a *app, p, topic string) mrCreateOut {
	t.Helper()
	ctx := context.Background()
	if _, err := a.gitBranchStart(ctx, "claude", branchStartIn{p, topic}); err != nil {
		t.Fatal(err)
	}
	_, _ = a.gitWriteFile(ctx, "claude", writeFileIn{p, topic + ".txt", topic + "\n"})
	if _, err := a.gitCommit(ctx, "claude", commitIn{p, topic}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.gitPush(ctx, "claude", projIn{p}); err != nil {
		t.Fatal(err)
	}
	mr, err := a.mergeRequest(ctx, "claude", mrCreateIn{p, topic})
	if err != nil {
		t.Fatal(err)
	}
	return mr
}

func grant(t *testing.T, a *app, p, agent string) {
	t.Helper()
	if _, err := a.db.Exec(`INSERT INTO merge_grants(project,agent,created) VALUES(?,?,1)`, p, agent); err != nil {
		t.Fatal(err)
	}
}

func TestChatMerge(t *testing.T) {
	a, remote, p := gitFixture(t)
	ctx := context.Background()
	mr := openMR(t, a, p, "feat")
	before := gitRaw(t, remote, "rev-parse", "main")
	good := mergeApprovedIn{mr.ID, mr.Head, "Merge 28 please"}
	refused := func(why, want, agent string, in mergeApprovedIn) {
		t.Helper()
		if _, err := a.mergeApproved(ctx, agent, in); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: got %v, want %q", why, err, want)
		}
		if gitRaw(t, remote, "rev-parse", "main") != before {
			t.Fatalf("%s: main moved", why)
		}
	}
	_, _ = a.reviewPost("chatgpt", reviewIn{mr.ID, "approve", "ok"})
	refused("no grant", "chat merge is off", "claude", good)
	grant(t, a, p, "claude")
	refused("another agent's grant", "chat merge is off", "chatgpt", good)
	refused("wrong head", "head does not match", "claude", mergeApprovedIn{mr.ID, before, "merge"})
	refused("short head", "head does not match", "claude", mergeApprovedIn{mr.ID, mr.Head[:8], "merge"})
	refused("no words", "owner_words", "claude", mergeApprovedIn{mr.ID, mr.Head, "  "})
	refused("unknown request", "not found", "claude", mergeApprovedIn{999, mr.Head, "merge"})
	_, _ = a.reviewPost("gemini", reviewIn{mr.ID, "changes", "no"})
	refused("change request", "only the owner can override", "claude", good)
	_, _ = a.db.Exec(`DELETE FROM reviews`)
	refused("no peer approval", "only the owner can override", "claude", good)
	_, _ = a.reviewPost("chatgpt", reviewIn{mr.ID, "approve", "ok"})

	out, err := a.mergeApproved(ctx, "claude", good)
	if err != nil {
		t.Fatal(err)
	}
	if got := gitRaw(t, remote, "rev-parse", "main"); got == before || got != out.Merge {
		t.Fatalf("main is %s, reported %s", got, out.Merge)
	}
	if msg := gitRaw(t, remote, "log", "-1", "--format=%s", "main"); !strings.Contains(msg, "reported by claude") || strings.Contains(msg, "approved by owner") {
		t.Fatalf("merge message %q", msg)
	}
	var n int
	_ = a.db.QueryRow(`SELECT COUNT(*) FROM audit WHERE tool='chat_merge' AND actor='claude' AND detail LIKE '%Merge 28 please%' AND result LIKE 'merged %'`).Scan(&n)
	if n != 1 {
		t.Fatalf("audit rows: %d", n)
	}
	if _, err := a.mergeApproved(ctx, "claude", good); err == nil {
		t.Fatal("merged twice")
	}
}

func TestChatMergeRefusesMovedBranch(t *testing.T) {
	a, remote, p := gitFixture(t)
	ctx := context.Background()
	mr := openMR(t, a, p, "feat")
	grant(t, a, p, "claude")
	_, _ = a.reviewPost("chatgpt", reviewIn{mr.ID, "approve", "ok"})
	_, _ = a.gitWriteFile(ctx, "claude", writeFileIn{p, "later.txt", "x\n"})
	_, _ = a.gitCommit(ctx, "claude", commitIn{p, "later"})
	_, _ = a.gitPush(ctx, "claude", projIn{p})
	if _, err := a.mergeApproved(ctx, "claude", mergeApprovedIn{mr.ID, mr.Head, "merge"}); err == nil || !strings.Contains(err.Error(), "moved") {
		t.Fatalf("stale head: %v", err)
	}
	if gitRaw(t, remote, "rev-list", "--count", "main") != "1" {
		t.Fatal("main moved")
	}
}

func TestChatMergeNeverOnOwnRepository(t *testing.T) {
	a, _ := testApp(t)
	addProject(t, a, selfProject, "https://example.com/a.git")
	grant(t, a, selfProject, "claude") // even a row placed by hand
	_, _ = a.db.Exec(`INSERT INTO merge_requests(project,author,branch,head_sha,summary,created) VALUES(?,'chatgpt','chatgpt/x','abc','s',1)`, selfProject)
	if _, err := a.mergeApproved(context.Background(), "claude", mergeApprovedIn{1, "abc", "merge"}); err == nil || !strings.Contains(err.Error(), "only from the dashboard") {
		t.Fatalf("got %v", err)
	}
}

func TestChatMergeGatedOverMCP(t *testing.T) {
	a, _ := testApp(t)
	tok := mkToken(t, a, "claude")
	_ = setSetting(a.db, "paused", "1")
	res := rpc(t, mcpStack(a), tok, "tools/call", map[string]any{"name": "merge_approved",
		"arguments": map[string]any{"request_id": 1, "head": "abc", "owner_words": "merge"}})
	if s := summarise(res["result"]); !strings.Contains(s, "paused") {
		t.Fatalf("paused agent reached merge: %v", res)
	}
}

func TestDashboardChatMergeGrant(t *testing.T) {
	a, _, _, mux := webEnv(t)
	addProject(t, a, "p", "https://example.com/a.git")
	addProject(t, a, selfProject, "https://example.com/b.git")
	cookie, csrf := adminSession(t, a)
	post := func(path, token string, v url.Values) int {
		v.Set("csrf", token)
		r := form("POST", path, v)
		r.AddCookie(cookie)
		return doReq(mux, r).Code
	}
	const path = "/admin/projects/chat-merge"
	post(path, "wrong", url.Values{"name": {"p"}, "agent": {"claude"}})
	doReq(mux, form("POST", path, url.Values{"csrf": {csrf}, "name": {"p"}, "agent": {"claude"}})) // no session
	if a.chatMergeAllowed("p", "claude") {
		t.Fatal("granted without session and CSRF")
	}
	post(path, csrf, url.Values{"name": {"p"}, "agent": {"claude", "mallory"}})
	post(path, csrf, url.Values{"name": {"nope"}, "agent": {"claude"}})
	post(path, csrf, url.Values{"name": {selfProject}, "agent": {"claude"}})
	var n int
	_ = a.db.QueryRow(`SELECT COUNT(*) FROM merge_grants`).Scan(&n)
	if n != 0 {
		t.Fatalf("%d grants from invalid forms", n)
	}
	post(path, csrf, url.Values{"name": {"p"}, "agent": {"claude"}})
	if !a.chatMergeAllowed("p", "claude") || a.chatMergeAllowed("p", "chatgpt") {
		t.Fatal("grant not limited to the ticked agent")
	}
	r := form("GET", "/admin", nil)
	r.AddCookie(cookie)
	if rr := doReq(mux, r); rr.Code != http.StatusOK || strings.Count(rr.Body.String(), `style="width:auto" checked`) != 1 || !strings.Contains(rr.Body.String(), "dashboard only") {
		t.Fatal("dashboard does not show the grant")
	}
	post(path, csrf, url.Values{"name": {"p"}})
	if a.chatMergeAllowed("p", "claude") {
		t.Fatal("unticking did not revoke")
	}
	grant(t, a, "p", "claude")
	post("/admin/projects/delete", csrf, url.Values{"name": {"p"}})
	if a.chatMergeAllowed("p", "claude") {
		t.Fatal("grant survived project removal")
	}
}
