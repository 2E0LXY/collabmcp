package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Chat merge lets an agent merge a request after the owner approves it in chat.
//
// The server cannot see the chat, so it cannot prove that approval was given.
// The control it does enforce is the owner's: chat merge is off until the owner
// switches it on in the dashboard, per project and per agent. The request must
// also have a peer approval, no outstanding change request and an unmoved head.
// Agents have no override; that stays in the dashboard.

// selfProject is this server's own repository. A merge there can change these
// rules, so it is only ever merged from the dashboard.
const selfProject = "collabmcp"

const maxOwnerWords = 500

type mergeApprovedIn struct {
	RequestID  int64  `json:"request_id"`
	Head       string `json:"head" jsonschema:"full head commit SHA the owner approved, from merge_request_list"`
	OwnerWords string `json:"owner_words" jsonschema:"the owner's approval message, copied word for word from this chat, max 500 bytes; written to the audit log"`
}

type mergeApprovedOut struct {
	ID     int64  `json:"id"`
	Status string `json:"status"`
	Branch string `json:"branch"`
	Merge  string `json:"merge_commit"`
}

func (a *app) chatMergeAllowed(project, agent string) bool {
	if project == selfProject {
		return false
	}
	var x int
	return a.db.QueryRow(`SELECT 1 FROM merge_grants WHERE project=? AND agent=?`, project, agent).Scan(&x) == nil
}

func (a *app) mergeApproved(ctx context.Context, agent string, in mergeApprovedIn) (mergeApprovedOut, error) {
	words := strings.TrimSpace(in.OwnerWords)
	if err := validText(words, maxOwnerWords, "owner_words"); err != nil {
		return mergeApprovedOut{}, err
	}
	res, err := a.mergeMR(ctx, in.RequestID, mergeBy{agent: agent, head: strings.TrimSpace(in.Head)})
	result := "merged " + res.Merge
	if err != nil {
		result = "error: " + err.Error()
	}
	// The generic tool audit shortens long text; keep the owner's words in full.
	audit(a.db, agent, "chat_merge", fmt.Sprintf("request #%d head %.40s owner said: %q", in.RequestID, in.Head, words), result)
	return res, err
}

// mergeBy says who is merging. The zero agent is the owner in the dashboard.
type mergeBy struct {
	agent    string
	head     string
	override bool // dashboard only
}

func (a *app) checkMergeBy(by mergeBy, project, head string) error {
	if by.agent == "" {
		return nil
	}
	if !a.chatMergeAllowed(project, by.agent) {
		if project == selfProject {
			return errors.New("this project is merged only from the dashboard")
		}
		return fmt.Errorf("chat merge is off for %s on %s: the owner can switch it on in the dashboard under Projects", by.agent, project)
	}
	if by.head != head {
		return errors.New("head does not match the request: show the owner the current head and ask again")
	}
	return nil
}

func (by mergeBy) message(branch string, id int64) string {
	if by.agent == "" {
		return fmt.Sprintf("Merge %s (request #%d, approved by owner)", branch, id)
	}
	return fmt.Sprintf("Merge %s (request #%d, owner approval in chat reported by %s)", branch, id, by.agent)
}

func (by mergeBy) result() string {
	if by.agent == "" {
		return "merged"
	}
	return "merged by " + by.agent + " on the owner's reported chat approval"
}

// ---- dashboard ----

type mergeGrantRow struct {
	Agent string
	On    bool
}

func (ad *admin) mergeGrantRows(project string, agents []agentRow) []mergeGrantRow {
	if project == selfProject {
		return nil
	}
	out := make([]mergeGrantRow, 0, len(agents))
	for _, g := range agents {
		out = append(out, mergeGrantRow{g.Name, ad.app.chatMergeAllowed(project, g.Name)})
	}
	return out
}

// projectChatMerge replaces the set of agents allowed to chat-merge a project.
func (ad *admin) projectChatMerge(w http.ResponseWriter, r *http.Request, _ string) {
	name, agents := r.PostForm.Get("name"), r.PostForm["agent"]
	fail := func(msg string) {
		audit(ad.db, "admin", "chat_merge_grant", name, "error: "+msg)
		back(w, r, "", msg)
	}
	if name == selfProject {
		fail("This project is merged only from the dashboard")
		return
	}
	// Same lock as merging, so switching off takes effect before the next merge.
	ad.app.mu.Lock()
	defer ad.app.mu.Unlock()
	tx, err := ad.db.Begin()
	if err != nil {
		fail("Could not save chat merge setting")
		return
	}
	defer func() { _ = tx.Rollback() }()
	var x int
	if tx.QueryRow(`SELECT 1 FROM projects WHERE name=?`, name).Scan(&x) != nil {
		fail("Unknown project")
		return
	}
	if _, err := tx.Exec(`DELETE FROM merge_grants WHERE project=?`, name); err != nil {
		fail("Could not save chat merge setting")
		return
	}
	for _, g := range agents {
		if tx.QueryRow(`SELECT 1 FROM agents WHERE name=?`, g).Scan(&x) != nil {
			fail("Unknown agent")
			return
		}
		if _, err := tx.Exec(`INSERT OR IGNORE INTO merge_grants(project,agent,created) VALUES(?,?,?)`, name, g, time.Now().Unix()); err != nil {
			fail("Could not save chat merge setting")
			return
		}
	}
	if err := tx.Commit(); err != nil {
		fail("Could not save chat merge setting")
		return
	}
	state := "off"
	if len(agents) > 0 {
		state = "on for " + strings.Join(agents, ", ")
	}
	audit(ad.db, "admin", "chat_merge_grant", name, state)
	back(w, r, "Chat merge "+state+" ("+name+")", "")
}
