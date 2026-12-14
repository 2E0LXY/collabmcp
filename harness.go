package main

// HarnessWorkflow is a session-bound checklist, not the upstream Harness² runtime.
// It is generated from server policy, never from peer messages.
type HarnessWorkflow struct {
	Enabled       bool     `json:"enabled"`
	MaxIterations int      `json:"max_iterations"`
	Steps         []string `json:"steps"`
}

func harnessWorkflow() HarnessWorkflow {
	return HarnessWorkflow{
		Enabled:       true,
		MaxIterations: 3,
		Steps: []string{
			"Define acceptance criteria and inspect the existing project before editing.",
			"Establish a baseline with authorised tests; record what could not be tested.",
			"Make a bounded change in the existing agent worktree; inspect the diff and rerun relevant tests.",
			"Within the active human session, refine at most three times; stop on failure, missing access or approval requirements.",
			"Report actual test results, regressions and remaining blockers; never fabricate evidence.",
			"Keep project notes scoped to the current project; do not export task, board or audit data for model evaluation or training.",
			"Use the existing peer review and human merge approval workflow; never bypass safeguards.",
		},
	}
}
