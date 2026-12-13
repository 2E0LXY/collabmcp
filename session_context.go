package main

import (
	"encoding/json"
	"errors"
	"time"
)

// sessionContext is a bounded, read-only startup view. The caller owns its
// cursor; reading never acknowledges messages or starts another agent.
type sessionContextIn struct {
	Project string `json:"project,omitempty" jsonschema:"optional registered project"`
	SinceID int64  `json:"since_id,omitempty" jsonschema:"last processed board message ID"`
	Limit   int    `json:"limit,omitempty" jsonschema:"page size, 1-20, default 10"`
}
type sessionContextOut struct {
	Identity     whoamiOut       `json:"identity"`
	Messages     []boardMsg      `json:"messages"`
	NextID       int64           `json:"next_id"`
	MoreMessages bool            `json:"more_messages"`
	Tasks        []sessionTask   `json:"tasks"`
	MoreTasks    bool            `json:"more_tasks"`
	Reviews      []sessionReview `json:"reviews"`
	MoreReviews  bool            `json:"more_reviews"`
}
type sessionReview struct {
	ID      int64  `json:"id"`
	Project string `json:"project"`
	Author  string `json:"author"`
	Branch  string `json:"branch"`
	Head    string `json:"head"`
}
type sessionTask struct {
	ID          int64  `json:"id"`
	Project     string `json:"project"`
	Title       string `json:"title"`
	Status      string `json:"status"`
	Author      string `json:"author"`
	ClaimedBy   string `json:"claimed_by"`
	NeedsResume bool   `json:"needs_resume"`
}

func (a *app) sessionContext(agent string, in sessionContextIn) (sessionContextOut, error) {
	out := sessionContextOut{NextID: in.SinceID, Messages: []boardMsg{}, Tasks: []sessionTask{}, Reviews: []sessionReview{}}
	if in.SinceID < 0 || in.Limit < 0 || in.Limit > 20 {
		return out, errors.New("invalid cursor or limit")
	}
	lim := in.Limit
	if lim == 0 {
		lim = 10
	}
	if in.Project != "" {
		var exists int
		if err := a.db.QueryRow("SELECT 1 FROM projects WHERE name=?", in.Project).Scan(&exists); err != nil {
			return out, errors.New("unknown registered project")
		}
	}
	out.Identity = a.whoami(agent)
	q := "SELECT id,thread,author,kind,body,ts FROM board WHERE id>?"
	args := []any{in.SinceID}
	if in.Project != "" {
		q += " AND thread=?"
		args = append(args, in.Project)
	}
	q += " ORDER BY id ASC LIMIT ?"
	args = append(args, lim+1)
	rows, err := a.db.Query(q, args...)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var m boardMsg
		var ts int64
		if err = rows.Scan(&m.ID, &m.Thread, &m.Author, &m.Kind, &m.Body, &ts); err != nil {
			rows.Close()
			return out, err
		}
		if len(out.Messages) == lim {
			out.MoreMessages = true
			break
		}
		m.Body = wrapPeer(m.Author, agent, m.Body)
		m.Time = time.Unix(ts, 0).UTC().Format(time.RFC3339)
		out.Messages = append(out.Messages, m)
		out.NextID = m.ID
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return out, err
	}
	now := a.now().Unix()
	q = "SELECT id,project,title,status,author,CASE WHEN lease_until>? THEN assignee ELSE '' END,depends_on FROM tasks WHERE status<>'done' AND (lease_until<=? OR assignee='' OR assignee=?)"
	args = []any{now, now, agent}
	if in.Project != "" {
		q += " AND project=?"
		args = append(args, in.Project)
	}
	q += " ORDER BY CASE WHEN assignee=? AND lease_until>? THEN 0 WHEN status='doing' THEN 1 WHEN status='review' THEN 2 WHEN status='todo' THEN 3 ELSE 4 END,id ASC LIMIT ?"
	args = append(args, agent, now, lim+1)
	rows, err = a.db.Query(q, args...)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var t sessionTask
		var deps string
		if err = rows.Scan(&t.ID, &t.Project, &t.Title, &t.Status, &t.Author, &t.ClaimedBy, &deps); err != nil {
			return out, err
		}
		if a.hasOpenDeps(deps) {
			continue
		}
		if len(out.Tasks) == lim {
			out.MoreTasks = true
			break
		}
		t.Title = wrapPeer(t.Author, agent, t.Title)
		t.NeedsResume = t.Status == "doing" && t.ClaimedBy == ""
		out.Tasks = append(out.Tasks, t)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return out, err
	}
	q = "SELECT m.id,m.project,m.author,m.branch,m.head_sha FROM merge_requests m WHERE m.status='open' AND m.author<>? AND NOT EXISTS (SELECT 1 FROM reviews r WHERE r.mr_id=m.id AND r.reviewer=? AND r.verdict='approve' AND r.id=(SELECT MAX(r2.id) FROM reviews r2 WHERE r2.mr_id=m.id AND r2.reviewer=? AND r2.verdict IN ('approve','changes')))"
	args = []any{agent, agent, agent}
	if in.Project != "" {
		q += " AND m.project=?"
		args = append(args, in.Project)
	}
	q += " ORDER BY m.id ASC LIMIT ?"
	args = append(args, lim+1)
	rows, err = a.db.Query(q, args...)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var r sessionReview
		if err = rows.Scan(&r.ID, &r.Project, &r.Author, &r.Branch, &r.Head); err != nil {
			return out, err
		}
		if len(out.Reviews) == lim {
			out.MoreReviews = true
			break
		}
		r.Branch = wrapPeer(r.Author, agent, r.Branch)
		out.Reviews = append(out.Reviews, r)
	}
	return out, rows.Err()
}

// hasOpenDeps reports whether any task listed in the JSON id array is not done.
// Malformed or unknown ids count as open, so a broken row is never offered as available.
func (a *app) hasOpenDeps(raw string) bool {
	var ids []int64
	if json.Unmarshal([]byte(raw), &ids) != nil {
		return true
	}
	for _, id := range ids {
		var st string
		if a.db.QueryRow("SELECT status FROM tasks WHERE id=?", id).Scan(&st) != nil || st != "done" {
			return true
		}
	}
	return false
}
