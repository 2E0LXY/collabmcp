package main

import (
	"path/filepath"
	"testing"
)

func TestCheckpointIsolationAndCursor(t *testing.T) {
	dir := t.TempDir()
	db, err := openDB(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	a := newApp(db, dir)
	if _, err = db.Exec("INSERT INTO projects(name,remote,created) VALUES(?,?,?)", "test", "https://example.org/test.git", 1); err != nil {
		t.Fatal(err)
	}
	m, err := a.boardPost("claude", boardPostIn{Thread: "test", Kind: "note", Body: "test"})
	if err != nil {
		t.Fatal(err)
	}
	out, err := a.checkpointSave("chatgpt", checkpointSaveIn{Project: "test", Cursor: m.ID, Note: "review next"})
	if err != nil || !out.Found || out.Cursor != m.ID {
		t.Fatalf("save: %+v %v", out, err)
	}
	other, err := a.checkpointGet("claude", checkpointGetIn{Project: "test"})
	if err != nil || other.Found {
		t.Fatalf("isolation: %+v %v", other, err)
	}
	if _, err = a.checkpointSave("chatgpt", checkpointSaveIn{Project: "test", Cursor: 0, Note: "older"}); err == nil {
		t.Fatal("accepted backward cursor")
	}
	if _, err = a.checkpointSave("chatgpt", checkpointSaveIn{Project: "test", Cursor: m.ID + 100, Note: "future"}); err == nil {
		t.Fatal("accepted nonexistent cursor")
	}
}
