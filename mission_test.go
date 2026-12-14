package main

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestMissionAccessAndChat(t *testing.T) {
	a, _, _, mux := webEnv(t)
	if rr := doReq(mux, httptest.NewRequest("GET", "/admin/mission", nil)); rr.Code != 303 {
		t.Fatal(rr.Code)
	}
	ck, csrf := adminSession(t, a)
	v := url.Values{"csrf": {"wrong"}, "thread": {"mission"}, "kind": {"note"}, "body": {"<script>alert(1)</script>"}}
	req := form("POST", "/admin/mission/chat", v)
	req.AddCookie(ck)
	if rr := doReq(mux, req); rr.Code != 403 {
		t.Fatal(rr.Code)
	}
	v.Set("csrf", csrf)
	req = form("POST", "/admin/mission/chat", v)
	req.AddCookie(ck)
	if rr := doReq(mux, req); rr.Code != 303 {
		t.Fatal(rr.Code, rr.Body.String())
	}
	req = httptest.NewRequest("GET", "/admin/mission?thread=mission", nil)
	req.AddCookie(ck)
	rr := doReq(mux, req)
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "&lt;script&gt;") || strings.Contains(rr.Body.String(), "<script>alert(1)</script>") {
		t.Fatal("Expected escaped chat")
	}
}
