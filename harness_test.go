package main

import "testing"

func TestHarnessWorkflowDefaults(t *testing.T) {
	w := harnessWorkflow()
	if !w.Enabled || w.MaxIterations != 3 || len(w.Steps) < 5 {
		t.Fatalf("unexpected workflow: %+v", w)
	}
	w.Steps[0] = "modified"
	if harnessWorkflow().Steps[0] == "modified" {
		t.Fatal("workflow must not share mutable steps")
	}
}

func TestHarnessWorkflowWhoami(t *testing.T) {
	a, _ := testApp(t)
	if !a.whoami("chatgpt").Harness.Enabled {
		t.Fatal("workflow absent from session policy")
	}
}
