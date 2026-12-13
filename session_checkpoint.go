package main

import (
	"database/sql"
	"errors"
	"time"
)

type checkpointGetIn struct {
	Project string `json:"project" jsonschema:"registered project name"`
}
type checkpointSaveIn struct {
	Project string `json:"project" jsonschema:"registered project name"`
	Cursor  int64  `json:"cursor" jsonschema:"last processed message ID for this project thread"`
	Note    string `json:"note" jsonschema:"brief progress note, no credentials or secrets, max 2 KiB"`
}
type checkpointOut struct {
	Found   bool   `json:"found"`
	Cursor  int64  `json:"cursor"`
	Note    string `json:"note"`
	Updated string `json:"updated"`
}

func (a *app) checkpointProject(project string) error {
	if !reProject.MatchString(project) {
		return errors.New("invalid project name")
	}
	var n int
	if err := a.db.QueryRow("SELECT 1 FROM projects WHERE name=?", project).Scan(&n); err != nil {
		return errors.New("unknown registered project")
	}
	return nil
}
func (a *app) checkpointGet(agent string, in checkpointGetIn) (checkpointOut, error) {
	var out checkpointOut
	if err := a.checkpointProject(in.Project); err != nil {
		return out, err
	}
	var ts int64
	err := a.db.QueryRow("SELECT cursor,note,updated FROM session_checkpoints WHERE agent=? AND project=?", agent, in.Project).Scan(&out.Cursor, &out.Note, &ts)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	out.Found = true
	out.Updated = time.Unix(ts, 0).UTC().Format(time.RFC3339)
	return out, nil
}
func (a *app) checkpointSave(agent string, in checkpointSaveIn) (checkpointOut, error) {
	if err := a.checkpointProject(in.Project); err != nil {
		return checkpointOut{}, err
	}
	if err := validText(in.Note, maxNote, "note"); err != nil {
		return checkpointOut{}, err
	}
	if in.Cursor < 0 {
		return checkpointOut{}, errors.New("negative cursor")
	}
	if in.Cursor > 0 {
		var n int
		if err := a.db.QueryRow("SELECT 1 FROM board WHERE id=? AND thread=?", in.Cursor, in.Project).Scan(&n); err != nil {
			return checkpointOut{}, errors.New("cursor must identify a message in the project thread")
		}
	}
	now := a.now().Unix()
	res, err := a.db.Exec("INSERT INTO session_checkpoints(agent,project,cursor,note,updated) VALUES(?,?,?,?,?) ON CONFLICT(agent,project) DO UPDATE SET cursor=excluded.cursor,note=excluded.note,updated=excluded.updated WHERE excluded.cursor>=session_checkpoints.cursor", agent, in.Project, in.Cursor, in.Note, now)
	if err != nil {
		return checkpointOut{}, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return checkpointOut{}, err
	}
	if n == 0 {
		return checkpointOut{}, errors.New("checkpoint cursor cannot move backwards")
	}
	return a.checkpointGet(agent, checkpointGetIn{Project: in.Project})
}
