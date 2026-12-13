package main

import "testing"

func TestGeminiRedirects(t *testing.T) {
	for _, u := range []string{
		"https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-example",
	} {
		if !redirectAllowed(u) {
			t.Errorf("expected accepted: %s", u)
		}
	}
	for _, u := range []string{
		"http://oauth-redirect.googleusercontent.com/r/example",
		"https://oauth-redirect.googleusercontent.com.evil.example/r/example",
		"https://oauth-redirect.googleusercontent.com:8443/r/example",
		"https://oauth-redirect.googleusercontent.com/r/",
		"https://oauth-redirect.googleusercontent.com/r/../example",
		"https://oauth-redirect.googleusercontent.com/r/example#fragment",
	} {
		if redirectAllowed(u) {
			t.Errorf("expected rejected: %s", u)
		}
	}
}
