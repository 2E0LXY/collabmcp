package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/bcrypt"
)

const (
	accessTTL = time.Hour
	codeTTL   = 5 * time.Minute
)

// Trusted OAuth callback hosts; Gemini callbacks are restricted separately.
var allowedRedirectHosts = map[string]bool{
	"claude.ai":           true,
	"claude.com":          true,
	"chatgpt.com":         true,
	"platform.openai.com": true,
}

func redirectAllowed(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Fragment != "" || u.User != nil {
		return false
	}
	h := strings.ToLower(u.Hostname())
	// RFC 8252 loopback redirects for native clients (e.g. Codex CLI): http, IP literal or localhost, any port.
	if u.Scheme == "http" {
		return h == "127.0.0.1" || h == "::1" || h == "localhost"
	}
	if u.Scheme == "https" && (h == "oauth-redirect.googleusercontent.com" || h == "oauth-redirect-sandbox.googleusercontent.com" || h == "oauth-redirect-test.googleusercontent.com") {
		if u.Port() != "" && u.Port() != "443" {
			return false
		}
		if u.RawPath != "" || u.RawQuery != "" {
			return false
		}
		parts := strings.Split(u.Path, "/")
		return len(parts) == 3 && (parts[1] == "r" || parts[1] == "a") && parts[2] != "" && parts[2] != "." && parts[2] != ".." && !strings.ContainsAny(parts[2], "\\%")
	}
	return u.Scheme == "https" && allowedRedirectHosts[h]
}

type authServer struct {
	db     *sql.DB
	issuer string

	mu     sync.Mutex
	fails  map[string]*failState // keyed by IP, and by IP|account
	acct   map[string]*failState // keyed by account name (slows only)
	global []time.Time           // recent failures from anywhere (slows only)
	sleep  func(time.Duration)

	totpNow func() time.Time // test hook; nil means time.Now

	regMu  sync.Mutex
	regLog map[string][]time.Time
}

const (
	maxClients         = 500
	registerPerIPHour  = 10
	unusedClientMaxAge = 24 * time.Hour
	registerTrackedIPs = 10000
)

// registerAllowed applies the per-IP registration rate (registerPerIPHour per hour).
func (a *authServer) registerAllowed(ip string) bool {
	a.regMu.Lock()
	defer a.regMu.Unlock()
	now := time.Now()
	if a.regLog == nil || len(a.regLog) > registerTrackedIPs {
		a.regLog = map[string][]time.Time{}
	}
	keep := a.regLog[ip][:0]
	for _, t := range a.regLog[ip] {
		if now.Sub(t) < time.Hour {
			keep = append(keep, t)
		}
	}
	if len(keep) >= registerPerIPHour {
		a.regLog[ip] = keep
		return false
	}
	a.regLog[ip] = append(keep, now)
	return true
}

// purgeUnusedClients removes clients older than 24 h that never completed authorisation
// (no code or token was ever issued for them, or all of those have expired and been purged).
func purgeUnusedClients(db *sql.DB, now time.Time) {
	_, _ = db.Exec(`DELETE FROM oauth_clients WHERE created < ?
		AND id NOT IN (SELECT client_id FROM oauth_tokens)
		AND id NOT IN (SELECT client_id FROM oauth_codes)`, now.Add(-unusedClientMaxAge).Unix())
}

// totpStep returns the 30-second step of the first code in the +-1 window that equals code, or -1.
func totpStep(secret, code string, now time.Time) int64 {
	code = strings.TrimSpace(code)
	opts := totp.ValidateOpts{Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1}
	cur := now.Unix() / 30
	found := int64(-1)
	for _, c := range []int64{cur - 1, cur, cur + 1} {
		want, err := totp.GenerateCodeCustom(secret, time.Unix(c*30, 0), opts)
		if err == nil && subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			found = c
		}
	}
	return found
}

// consumeTOTPStep records step as used for account. It returns false when that step, or a later one,
// was already used, so a code cannot be replayed within its validity window.
func consumeTOTPStep(db *sql.DB, account string, step int64) bool {
	k := "totp_last_step:" + acctKey(account)
	_, _ = db.Exec(`INSERT OR IGNORE INTO settings(k,v) VALUES(?,'0')`, k)
	res, err := db.Exec(`UPDATE settings SET v=? WHERE k=? AND CAST(v AS INTEGER) < ?`, strconv.FormatInt(step, 10), k, step)
	n, nerr := rowsAffected(res, err)
	return nerr == nil && n == 1
}

// credsOK checks username, password and (when enabled) the TOTP code.
// Every check runs, so timing does not reveal which part was wrong. A TOTP code is accepted
// once per account: a replay of an already-used time step fails.
func (a *authServer) credsOK(user, pw, code string) bool {
	hash := getSetting(a.db, "pw_hash")
	if hash == "" {
		return false
	}
	uOK := subtle.ConstantTimeCompare([]byte(user), []byte(getSetting(a.db, "admin_user"))) == 1
	pOK := bcrypt.CompareHashAndPassword([]byte(hash), []byte(pw)) == nil
	step := int64(0)
	if sec := getSetting(a.db, "totp_secret"); sec != "" {
		now := time.Now
		if a.totpNow != nil {
			now = a.totpNow
		}
		step = totpStep(sec, code, now())
		if step < 0 {
			return false
		}
	}
	if !(uOK && pOK) {
		return false
	}
	if step > 0 && !consumeTOTPStep(a.db, user, step) {
		return false
	}
	return true
}

type failState struct {
	n     int
	until time.Time
	last  time.Time
}

func newAuthServer(db *sql.DB, issuer string) *authServer {
	return &authServer{db: db, issuer: strings.TrimRight(issuer, "/"), fails: map[string]*failState{},
		acct: map[string]*failState{}, sleep: time.Sleep}
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	// Trust X-Forwarded-For only from the local Caddy, and then only the LAST entry: that is the
	// address Caddy itself appended. Earlier entries are client-supplied and can be forged.
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		for _, h := range r.Header.Values("X-Forwarded-For") {
			parts := strings.Split(h, ",")
			if c := net.ParseIP(strings.TrimSpace(parts[len(parts)-1])); c != nil {
				host = c.String()
			}
		}
	}
	return host
}

// Login throttling. Hard lockouts are keyed by client IP (and by IP plus account name), so a
// third party can lock out only their own address, never the owner. Per-account and global
// failure counts only slow failed attempts down; a correct credential is never delayed or refused
// by them.
const (
	ipFailLimit      = 5
	ipLockFor        = 30 * time.Minute
	acctSlowAfter    = 3
	globalSlowAfter  = 30
	globalWindow     = 10 * time.Minute
	maxFailDelay     = 3 * time.Second
	failStateEntries = 10000
)

func acctKey(user string) string {
	user = strings.ToLower(strings.TrimSpace(user))
	if len(user) > 64 {
		user = user[:64]
	}
	return user
}

// locked reports whether this client IP is hard-locked.
func (a *authServer) locked(ip string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	f := a.fails[ip]
	return f != nil && time.Now().Before(f.until)
}

// recordFail notes a failed attempt from ip against account and then sleeps for the soft delay.
func (a *authServer) recordFail(ip, account string) {
	d := a.noteFail(ip, account)
	if d > 0 && a.sleep != nil {
		a.sleep(d)
	}
}

func (a *authServer) noteFail(ip, account string) time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	keep := a.global[:0]
	for _, t := range a.global {
		if now.Sub(t) < globalWindow {
			keep = append(keep, t)
		}
	}
	a.global = append(keep, now)

	bump := func(m map[string]*failState, key string, limit int, lock time.Duration) *failState {
		f := m[key]
		if f == nil {
			f = &failState{}
			m[key] = f
		}
		if now.Sub(f.last) > time.Hour {
			f.n = 0
		}
		f.n++
		f.last = now
		if limit > 0 && f.n >= limit {
			f.until = now.Add(lock)
			f.n = 0
		}
		return f
	}
	bump(a.fails, ip, ipFailLimit, ipLockFor)
	// Per IP and account: a lock that cannot affect any other address.
	bump(a.fails, ip+"|"+acctKey(account), ipFailLimit, ipLockFor)
	af := bump(a.acct, acctKey(account), 0, 0)
	if len(a.fails) > failStateEntries || len(a.acct) > failStateEntries {
		a.fails, a.acct = map[string]*failState{}, map[string]*failState{}
	}
	var d time.Duration
	if af.n > acctSlowAfter {
		d = time.Duration(af.n-acctSlowAfter) * 250 * time.Millisecond
	}
	if len(a.global) > globalSlowAfter {
		d += time.Duration(len(a.global)-globalSlowAfter) * 100 * time.Millisecond
	}
	if d > maxFailDelay {
		d = maxFailDelay
	}
	return d
}

func (a *authServer) recordOK(ip, account string) {
	a.mu.Lock()
	delete(a.fails, ip)
	delete(a.fails, ip+"|"+acctKey(account))
	delete(a.acct, acctKey(account))
	a.mu.Unlock()
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func oauthErr(w http.ResponseWriter, code int, e, desc string) {
	writeJSON(w, code, map[string]string{"error": e, "error_description": desc})
}

func (a *authServer) routes(mux *http.ServeMux) {
	prm := func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{
			"resource":                 a.issuer + "/mcp",
			"authorization_servers":    []string{a.issuer},
			"bearer_methods_supported": []string{"header"},
		})
	}
	mux.HandleFunc("GET /.well-known/oauth-protected-resource", prm)
	mux.HandleFunc("GET /.well-known/oauth-protected-resource/mcp", prm)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{
			"issuer":                                a.issuer,
			"authorization_endpoint":                a.issuer + "/authorize",
			"token_endpoint":                        a.issuer + "/token",
			"registration_endpoint":                 a.issuer + "/register",
			"response_types_supported":              []string{"code"},
			"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
			"code_challenge_methods_supported":      []string{"S256"},
			"token_endpoint_auth_methods_supported": []string{"none"},
		})
	})
	mux.HandleFunc("POST /register", a.register)
	mux.HandleFunc("GET /authorize", a.authorizeGet)
	mux.HandleFunc("POST /authorize", a.authorizePost)
	mux.HandleFunc("POST /token", a.token)
}

func (a *authServer) register(w http.ResponseWriter, r *http.Request) {
	if !a.registerAllowed(clientIP(r)) {
		w.Header().Set("Retry-After", "3600")
		oauthErr(w, 429, "temporarily_unavailable", "too many registrations from this address")
		return
	}
	var req struct {
		ClientName   string   `json:"client_name"`
		RedirectURIs []string `json:"redirect_uris"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil || len(req.RedirectURIs) == 0 || len(req.RedirectURIs) > 10 {
		oauthErr(w, 400, "invalid_client_metadata", "redirect_uris required")
		return
	}
	for _, u := range req.RedirectURIs {
		if !redirectAllowed(u) {
			oauthErr(w, 400, "invalid_redirect_uri", "redirect host not permitted")
			return
		}
	}
	name := req.ClientName
	if len(name) > 100 {
		name = name[:100]
	}
	id := randToken(16)
	uris, _ := json.Marshal(req.RedirectURIs)
	purgeUnusedClients(a.db, time.Now())
	var n int
	if err := a.db.QueryRow(`SELECT COUNT(*) FROM oauth_clients`).Scan(&n); err != nil {
		oauthErr(w, 500, "server_error", "")
		return
	}
	if n >= maxClients {
		oauthErr(w, 503, "temporarily_unavailable", "client registration is full")
		return
	}
	if _, err := a.db.Exec(`INSERT INTO oauth_clients(id,name,redirect_uris,created) VALUES(?,?,?,?)`, id, name, string(uris), time.Now().Unix()); err != nil {
		oauthErr(w, 500, "server_error", "")
		return
	}
	writeJSON(w, 201, map[string]any{
		"client_id":                  id,
		"client_name":                name,
		"redirect_uris":              req.RedirectURIs,
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
	})
}

func (a *authServer) client(id string) (string, []string, bool) {
	var name, raw string
	if err := a.db.QueryRow(`SELECT name,redirect_uris FROM oauth_clients WHERE id=?`, id).Scan(&name, &raw); err != nil {
		return "", nil, false
	}
	var uris []string
	_ = json.Unmarshal([]byte(raw), &uris)
	return name, uris, true
}

var loginTmpl = template.Must(template.New("login").Parse(`<!doctype html>
<html lang="en-GB"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>collabmcp sign-in</title>
<style>body{font:16px system-ui,sans-serif;max-width:22rem;margin:4rem auto;padding:0 1rem}
input,select,button{width:100%;box-sizing:border-box;padding:.6rem;margin:.3rem 0 1rem;font:inherit}
.err{color:#b00020}small{color:#555}</style></head><body>
<h1>collabmcp</h1>
<p><small>Authorise <b>{{.Client}}</b> to collaborate as the agent you choose below. Pick the agent that matches the chat session you are connecting.</small></p>
{{if .Err}}<p class="err">{{.Err}}</p>{{end}}
<form method="post" action="/authorize" autocomplete="off">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="client_id" value="{{.ClientID}}">
<input type="hidden" name="redirect_uri" value="{{.RedirectURI}}">
<input type="hidden" name="state" value="{{.State}}">
<input type="hidden" name="code_challenge" value="{{.Challenge}}">
<label>Agent<select name="agent" required>{{range .Agents}}<option value="{{.}}">{{.}}</option>{{end}}</select></label>
<label>Username<input name="username" autocomplete="username" required autofocus></label>
<label>Password<input type="password" name="password" autocomplete="current-password" required></label>
<label>Authenticator code <small>(only if enabled)</small><input name="totp" inputmode="numeric" maxlength="6"></label>
<button type="submit">Authorise</button></form></body></html>`))

type loginData struct {
	Client, ClientID, RedirectURI, State, Challenge, CSRF, Err string
	Agents                                                     []string
}

func secHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("X-Content-Type-Options", "nosniff")
}

// validateAuthz checks the client/redirect pair and PKCE parameters.
func (a *authServer) validateAuthz(clientID, redirect, challenge string) (string, string) {
	name, uris, ok := a.client(clientID)
	if !ok {
		return "", "unknown client"
	}
	match := false
	for _, u := range uris {
		if u == redirect {
			match = true
		}
	}
	if !match || !redirectAllowed(redirect) {
		return "", "redirect_uri not registered"
	}
	if len(challenge) < 43 || len(challenge) > 128 {
		return "", "PKCE code_challenge required"
	}
	if name == "" {
		name = "an MCP client"
	}
	return name, ""
}

func (a *authServer) authorizeGet(w http.ResponseWriter, r *http.Request) {
	secHeaders(w)
	q := r.URL.Query()
	if q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" {
		http.Error(w, "unsupported request", 400)
		return
	}
	name, msg := a.validateAuthz(q.Get("client_id"), q.Get("redirect_uri"), q.Get("code_challenge"))
	if msg != "" {
		http.Error(w, msg, 400)
		return
	}
	if getSetting(a.db, "pw_hash") == "" {
		http.Error(w, "server not configured (run: collabmcp passwd)", 503)
		return
	}
	csrf := randToken(18)
	http.SetCookie(w, &http.Cookie{Name: "csrf", Value: csrf, Path: "/authorize", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: 600})
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = loginTmpl.Execute(w, loginData{name, q.Get("client_id"), q.Get("redirect_uri"), q.Get("state"), q.Get("code_challenge"), csrf, "", a.enabledAgents()})
}

func (a *authServer) authorizePost(w http.ResponseWriter, r *http.Request) {
	secHeaders(w)
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", 400)
		return
	}
	f := r.PostForm
	c, err := r.Cookie("csrf")
	if err != nil || subtle.ConstantTimeCompare([]byte(c.Value), []byte(f.Get("csrf"))) != 1 {
		http.Error(w, "csrf check failed", 403)
		return
	}
	clientID, redirect, challenge, state := f.Get("client_id"), f.Get("redirect_uri"), f.Get("code_challenge"), f.Get("state")
	name, msg := a.validateAuthz(clientID, redirect, challenge)
	if msg != "" {
		http.Error(w, msg, 400)
		return
	}
	ip := clientIP(r)
	rerender := func(code int, e string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(code)
		_ = loginTmpl.Execute(w, loginData{name, clientID, redirect, state, challenge, f.Get("csrf"), e, a.enabledAgents()})
	}
	if a.locked(ip) {
		audit(a.db, "admin", "oauth_login", ip, "locked")
		rerender(429, "Too many attempts. Try again later.")
		return
	}
	if !a.credsOK(f.Get("username"), f.Get("password"), f.Get("totp")) {
		a.recordFail(ip, f.Get("username"))
		audit(a.db, "admin", "oauth_login", ip, "failed")
		rerender(401, "Invalid credentials.")
		return
	}
	a.recordOK(ip, f.Get("username"))
	agent := f.Get("agent")
	if !a.agentOK(agent) {
		rerender(400, "Choose an enabled agent.")
		return
	}
	code := randToken(32)
	_, err = a.db.Exec(`INSERT INTO oauth_codes(hash,client_id,redirect_uri,challenge,agent,expires,grant_id) VALUES(?,?,?,?,?,?,?)`,
		hashToken(code), clientID, redirect, challenge, agent, time.Now().Add(codeTTL).Unix(), randToken(12))
	if err != nil {
		http.Error(w, "server error", 500)
		return
	}
	audit(a.db, "admin", "oauth_login", ip, "ok client="+name+" agent="+agent)
	u, _ := url.Parse(redirect)
	qs := u.Query()
	qs.Set("code", code)
	if state != "" {
		qs.Set("state", state)
	}
	u.RawQuery = qs.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

// issue creates an access/refresh pair belonging to grant. Both rows are written in one transaction.
func (a *authServer) issue(clientID, agent, grant string) (map[string]any, error) {
	at, rt := randToken(32), randToken(32)
	now := time.Now()
	tx, err := a.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	for _, r := range []struct {
		tok, kind string
		exp       int64
	}{{at, "access", now.Add(accessTTL).Unix()}, {rt, "refresh", noExpiry}} {
		if _, err := tx.Exec(`INSERT INTO oauth_tokens(hash,kind,client_id,agent,expires,grant_id) VALUES(?,?,?,?,?,?)`,
			hashToken(r.tok), r.kind, clientID, agent, r.exp, grant); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return map[string]any{"access_token": at, "token_type": "Bearer", "expires_in": int(accessTTL.Seconds()), "refresh_token": rt}, nil
}

// revokeGrant removes every token (access, refresh and used-refresh tombstones) of one grant.
func (a *authServer) revokeGrant(grant string) {
	if grant != "" {
		_, _ = a.db.Exec(`DELETE FROM oauth_tokens WHERE grant_id=?`, grant)
	}
}

func (a *authServer) token(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		oauthErr(w, 400, "invalid_request", "")
		return
	}
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		code, verifier := r.PostForm.Get("code"), r.PostForm.Get("code_verifier")
		var clientID, redirect, challenge, agent, grant string
		var exp int64
		tx, err := a.db.Begin()
		if err != nil {
			oauthErr(w, 500, "server_error", "")
			return
		}
		defer tx.Rollback()
		err = tx.QueryRow(`SELECT client_id,redirect_uri,challenge,agent,expires,grant_id FROM oauth_codes WHERE hash=?`, hashToken(code)).Scan(&clientID, &redirect, &challenge, &agent, &exp, &grant)
		if err != nil {
			oauthErr(w, 400, "invalid_grant", "unknown code")
			return
		}
		// Single use: only the request whose DELETE removes the row may continue.
		res, err := tx.Exec(`DELETE FROM oauth_codes WHERE hash=?`, hashToken(code))
		if n, nerr := rowsAffected(res, err); nerr != nil || n != 1 {
			oauthErr(w, 400, "invalid_grant", "code already used")
			return
		}
		if err := tx.Commit(); err != nil {
			oauthErr(w, 400, "invalid_grant", "code already used")
			return
		}
		sum := sha256.Sum256([]byte(verifier))
		calc := base64.RawURLEncoding.EncodeToString(sum[:])
		if time.Now().Unix() > exp || subtle.ConstantTimeCompare([]byte(calc), []byte(challenge)) != 1 ||
			r.PostForm.Get("client_id") != clientID || r.PostForm.Get("redirect_uri") != redirect {
			oauthErr(w, 400, "invalid_grant", "verification failed")
			return
		}
		out, err := a.issue(clientID, agent, grant)
		if err != nil {
			oauthErr(w, 500, "server_error", "")
			return
		}
		writeJSON(w, 200, out)
	case "refresh_token":
		rt := r.PostForm.Get("refresh_token")
		var clientID, agent, kind, grant string
		var exp int64
		tx, err := a.db.Begin()
		if err != nil {
			oauthErr(w, 500, "server_error", "")
			return
		}
		defer tx.Rollback()
		err = tx.QueryRow(`SELECT client_id,agent,expires,kind,grant_id FROM oauth_tokens WHERE hash=? AND kind IN ('refresh','refresh_used')`, hashToken(rt)).Scan(&clientID, &agent, &exp, &kind, &grant)
		if err != nil || time.Now().Unix() > exp {
			oauthErr(w, 400, "invalid_grant", "refresh token invalid")
			return
		}
		if kind == "refresh_used" {
			// A rotated refresh token came back: assume theft and revoke the whole grant.
			_ = tx.Rollback()
			a.revokeGrant(grant)
			audit(a.db, "admin", "oauth_refresh_reuse", clientID, "grant revoked agent="+agent)
			oauthErr(w, 400, "invalid_grant", "refresh token reused; grant revoked")
			return
		}
		if cid := r.PostForm.Get("client_id"); cid != "" && cid != clientID {
			oauthErr(w, 400, "invalid_grant", "client mismatch")
			return
		}
		// Rotate: keep the spent token as a tombstone so reuse is detectable. Exactly one caller wins.
		res, err := tx.Exec(`UPDATE oauth_tokens SET kind='refresh_used', expires=? WHERE hash=? AND kind='refresh'`,
			time.Now().Add(spentRefreshKeep).Unix(), hashToken(rt))
		if n, nerr := rowsAffected(res, err); nerr != nil || n != 1 {
			_ = tx.Rollback()
			a.revokeGrant(grant)
			audit(a.db, "admin", "oauth_refresh_reuse", clientID, "concurrent redemption, grant revoked agent="+agent)
			oauthErr(w, 400, "invalid_grant", "refresh token already used; grant revoked")
			return
		}
		if err := tx.Commit(); err != nil {
			oauthErr(w, 400, "invalid_grant", "refresh token already used")
			return
		}
		if grant == "" {
			grant = randToken(12)
		}
		out, err := a.issue(clientID, agent, grant)
		if err != nil {
			oauthErr(w, 500, "server_error", "")
			return
		}
		writeJSON(w, 200, out)
	default:
		oauthErr(w, 400, "unsupported_grant_type", "")
	}
}

// rowsAffected returns the affected-row count of an Exec result, folding in its error.
func rowsAffected(res sql.Result, err error) (int64, error) {
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (a *authServer) agentOK(name string) bool {
	var en int
	return a.db.QueryRow(`SELECT enabled FROM agents WHERE name=?`, name).Scan(&en) == nil && en == 1
}

func (a *authServer) enabledAgents() []string {
	out := []string{}
	if rows, err := a.db.Query(`SELECT name FROM agents WHERE enabled=1 ORDER BY name`); err == nil {
		for rows.Next() {
			var n string
			if rows.Scan(&n) == nil {
				out = append(out, n)
			}
		}
		rows.Close()
	}
	return out
}
