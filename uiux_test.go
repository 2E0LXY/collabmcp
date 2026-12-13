package main

import (
	"reflect"
	"strings"
	"testing"
)

func TestUIUXSearchArguments(t *testing.T) {
	got, err := uiuxSearchArgs(uiuxInput{Query:"dashboard layout", Domain:"ux", Limit:3})
	want := []string{"--json","-n","3","--domain","ux","--","dashboard layout"}
	if err != nil || !reflect.DeepEqual(got,want) { t.Fatalf("got %v: %v",got,err) }
	for _, in := range []uiuxInput{
		{Query:"--persist"},
		{Query:"x",Domain:"../../etc"},
		{Query:"x",Domain:"ux",Stack:"react"},
		{Query:"x",Limit:11},
		{Query:"x\ny"},
	} {
		if _,err:=uiuxSearchArgs(in); err==nil { t.Fatalf("accepted invalid input %+v",in) }
	}
}

func TestUIUXDesignArguments(t *testing.T) {
	got,err:=uiuxDesignArgs(uiuxDesignInput{Query:"weather dashboard",Tokens:"css"})
	want:=[]string{"--design-system","--tokens","css","--","weather dashboard"}
	if err!=nil || !reflect.DeepEqual(got,want) {t.Fatalf("got %v: %v",got,err)}
	if _,err:=uiuxDesignArgs(uiuxDesignInput{Query:"dashboard",Tokens:"--persist"});err==nil {t.Fatal("invalid token format accepted")}
}

func TestUIUXOutputBound(t *testing.T) {
	var b uiuxBuffer
	_,_ = b.Write([]byte(strings.Repeat("x",uiuxMaxOutput+1)))
	if b.Len()!=uiuxMaxOutput || !b.overflow {t.Fatal("output cap failed")}
}

func TestUIUXSessionGuidance(t *testing.T) {
	a, _ := testApp(t)
	w := a.whoami("chatgpt")
	if !strings.Contains(w.UIUXGuidance, "UI/UX Pro Max") || len(w.Rules) != 7 { t.Fatal("UI guidance missing or existing rules changed") }
}
