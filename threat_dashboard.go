package main

import (
	"io"
	"net/http"
	"os"
)

const threatDashboardPath = "/var/lib/fleet-threat-view/dashboard.html"

func (ad *admin) threatDashboard(w http.ResponseWriter, r *http.Request) {
	ad.serveThreatDashboard(w, r, threatDashboardPath)
}

func (ad *admin) serveThreatDashboard(w http.ResponseWriter, r *http.Request, path string) {
	secHeaders(w)
	w.Header().Set("Cache-Control", "no-store")
	if _, _, ok := ad.session(r); !ok {
		http.Redirect(w, r, "/admin", http.StatusSeeOther)
		return
	}
	f, err := os.Open(path)
	if err != nil {
		http.Error(w, "Threat dashboard unavailable", http.StatusServiceUnavailable)
		return
	}
	defer f.Close()
	const maxSize = 1 << 20
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxSize {
		http.Error(w, "Threat dashboard unavailable", http.StatusServiceUnavailable)
		return
	}
	body, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil || len(body) > maxSize {
		http.Error(w, "Threat dashboard unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; sandbox")
	_, _ = w.Write(body)
}
