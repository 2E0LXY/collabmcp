package main

import (
 "path/filepath"
 "testing"
)

func TestSessionContextCursor(t *testing.T) {
 dir:=t.TempDir()
 db,err:=openDB(filepath.Join(dir,"test.db"))
 if err!=nil {t.Fatal(err)}
 defer db.Close()
 a:=newApp(db,dir)
 for _,body:=range []string{"first","second","third"} {
  if _,err:=a.boardPost("claude",boardPostIn{Thread:"test",Kind:"note",Body:body});err!=nil {t.Fatal(err)}
 }
 first,err:=a.sessionContext("chatgpt",sessionContextIn{Limit:2})
 if err!=nil {t.Fatal(err)}
 if len(first.Messages)!=2 || !first.MoreMessages || first.NextID!=first.Messages[1].ID {t.Fatalf("unexpected page: %+v",first)}
 second,err:=a.sessionContext("chatgpt",sessionContextIn{Limit:2,SinceID:first.NextID})
 if err!=nil {t.Fatal(err)}
 if len(second.Messages)!=1 || second.MoreMessages || second.NextID<=first.NextID {t.Fatalf("unexpected next page: %+v",second)}
 if _,err:=a.sessionContext("chatgpt",sessionContextIn{Limit:21});err==nil {t.Fatal("accepted oversized page")}
}
