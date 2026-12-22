package main

// The session tools are registered in registerTools; declare which of them only read so
// TestToolAnnotations checks their readOnlyHint (kept out of core_test.go to avoid merge conflicts).
func init() {
	readOnlyTools["cloudflare_status"] = true
	readOnlyTools["session_context"] = true
	readOnlyTools["session_checkpoint_get"] = true
}
