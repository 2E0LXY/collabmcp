package main

import (
	"encoding/json"
	"testing"
	"time"
)

func TestCloudflareStatusValidation(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	f := cloudflareFeed{SchemaVersion: 1, GeneratedAt: now.Format(time.RFC3339)}
	for _, name := range cloudflareSections {
		f.Sections = append(f.Sections, cloudflareSection{Name: name, State: "not_configured"})
	}
	b, _ := json.Marshal(f)
	if out := decodeCloudflare(b, now); out.Status != "not_configured" || !out.AdvisoryOnly {
		t.Fatalf("unexpected result: %+v", out)
	}
	if out := decodeCloudflare(b, now.Add(time.Hour)); out.Status != "unavailable" {
		t.Fatal("stale accepted")
	}
	zero := 0
	for i := range f.Sections {
		f.Sections[i].State = "ok"
		f.Sections[i].Count = &zero
		if f.Sections[i].Name == "tunnels" || f.Sections[i].Name == "default_split_excludes" {
			f.Sections[i].Attention = &zero
		}
	}
	b, _ = json.Marshal(f)
	if decodeCloudflare(b, now).Status != "current" {
		t.Fatal("current rejected")
	}
	f.Sections[0].Name = "arbitrary"
	b, _ = json.Marshal(f)
	if decodeCloudflare(b, now).Status != "unavailable" {
		t.Fatal("unknown field accepted")
	}
}
