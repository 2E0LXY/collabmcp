package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"syscall"
	"time"
)

const cloudflarePath = "/var/lib/fleet-cloudflare/cloudflare.json"

var cloudflareSections = [...]string{"zones", "dns_records", "tunnels", "warp_devices", "device_profiles", "managed_networks", "default_split_excludes", "gateway_rules"}

type cloudflareSection struct {
	Name      string `json:"name"`
	State     string `json:"state"`
	Count     *int   `json:"count"`
	Attention *int   `json:"attention"`
}
type cloudflareFeed struct {
	SchemaVersion int                 `json:"schema_version"`
	GeneratedAt   string              `json:"generated_at"`
	Sections      []cloudflareSection `json:"sections"`
}
type cloudflareStatusOut struct {
	Status       string              `json:"status"`
	GeneratedAt  string              `json:"generated_at"`
	Sections     []cloudflareSection `json:"sections"`
	AdvisoryOnly bool                `json:"advisory_only"`
	Message      string              `json:"message"`
}

func cloudflareUnavailable() cloudflareStatusOut {
	return cloudflareStatusOut{Status: "unavailable", Sections: []cloudflareSection{}, AdvisoryOnly: true, Message: "Cloudflare feed unavailable or stale. No configuration or security conclusion can be drawn."}
}
func decodeCloudflare(raw []byte, now time.Time) cloudflareStatusOut {
	bad := cloudflareUnavailable()
	if len(raw) > 8192 {
		return bad
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var f cloudflareFeed
	if dec.Decode(&f) != nil || dec.Decode(new(any)) != io.EOF || f.SchemaVersion != 1 || len(f.Sections) != len(cloudflareSections) {
		return bad
	}
	stamp, err := time.Parse(time.RFC3339, f.GeneratedAt)
	if err != nil || stamp.After(now.Add(2*time.Minute)) || now.Sub(stamp) > 45*time.Minute {
		return bad
	}
	_, off := stamp.Zone()
	if off != 0 {
		return bad
	}
	ok, missing := 0, 0
	for i, s := range f.Sections {
		if s.Name != cloudflareSections[i] {
			return bad
		}
		switch s.State {
		case "ok":
			if s.Count == nil || *s.Count < 0 || *s.Count > 5000 {
				return bad
			}
			if s.Name == "tunnels" || s.Name == "default_split_excludes" {
				if s.Attention == nil || *s.Attention < 0 || *s.Attention > *s.Count {
					return bad
				}
			} else if s.Attention != nil {
				return bad
			}
			ok++
		case "not_configured", "unavailable":
			if s.Count != nil || s.Attention != nil {
				return bad
			}
			if s.State == "not_configured" {
				missing++
			}
		default:
			return bad
		}
	}
	out := cloudflareStatusOut{GeneratedAt: f.GeneratedAt, Sections: f.Sections, AdvisoryOnly: true, Status: "partial", Message: "One or more API sections are unavailable. Check token scopes and Cloudflare status."}
	if ok == len(f.Sections) {
		out.Status = "current"
		out.Message = "Read-only inventory counts are current, not proof of security or local LAN isolation. Tunnel attention counts non-healthy tunnels; split-exclude attention counts private-range overlaps."
	}
	if missing == len(f.Sections) {
		out.Status = "not_configured"
		out.Message = "Waiting for an owner-provided read-only Cloudflare credential."
	}
	if ok == 0 && missing != len(f.Sections) {
		out.Status = "unavailable"
	}
	return out
}
func readCloudflare(path string, now time.Time, rootOnly bool) cloudflareStatusOut {
	bad := cloudflareUnavailable()
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 8192 {
		return bad
	}
	if rootOnly {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || info.Mode().Perm() != 0640 {
			return bad
		}
	}
	file, err := os.Open(path)
	if err != nil {
		return bad
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return bad
	}
	raw, err := io.ReadAll(io.LimitReader(file, 8193))
	if err != nil {
		return bad
	}
	return decodeCloudflare(raw, now)
}
func cloudflareStatus() cloudflareStatusOut {
	return readCloudflare(cloudflarePath, time.Now().UTC(), true)
}
