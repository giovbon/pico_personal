package storage

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestSearchAuditEntriesFiltersAndPaginates(t *testing.T) {
	ctx:=context.Background()
	db,err:=Open(ctx,filepath.Join(t.TempDir(),"audit.db"))
	if err!=nil{t.Fatalf("Open() error = %v",err)}
	defer db.Close()
	if err:=db.Migrate(ctx);err!=nil{t.Fatalf("Migrate() error = %v",err)}

	base:=time.Date(2027,1,1,12,0,0,0,time.UTC)
	entries:=[]AuditEntry{
		{ID:"audit-1",Principal:"admin",Action:"local_read",ResourceType:"document",ResourceID:"doc-1",Decision:"allow",DetailsJSON:`{"classification":"normal","policy_id":"policy-1"}`,CreatedAt:base},
		{ID:"audit-2",Principal:"admin",Action:"local_write",ResourceType:"document",ResourceID:"doc-2",Decision:"deny",DetailsJSON:`{"classification":"normal","policy_id":"policy-2"}`,CreatedAt:base.Add(time.Minute)},
		{ID:"audit-3",Principal:"agent",Action:"tool_execute",ResourceType:"tool",Decision:"approval",DetailsJSON:`{"classification":"sensitive","tool":"mail_send"}`,CreatedAt:base.Add(2*time.Minute)},
		{ID:"audit-4",Principal:"admin",Action:"local_write",ResourceType:"task",ResourceID:"task-1",Decision:"allow",DetailsJSON:`{"classification":"normal"}`,CreatedAt:base.Add(3*time.Minute)},
	}
	for _,entry:=range entries{
		if err:=db.AppendAuditEntry(ctx,entry);err!=nil{t.Fatalf("AppendAuditEntry(%s) error = %v",entry.ID,err)}
	}

	since:=base.Add(30*time.Second)
	until:=base.Add(3*time.Minute)
	found,total,err:=db.SearchAuditEntries(ctx,AuditFilter{
		Principal:"admin",Action:"local_write",Since:&since,Until:&until,Limit:10,
	})
	if err!=nil{t.Fatalf("SearchAuditEntries() error = %v",err)}
	if total!=2 || len(found)!=2{t.Fatalf("filtered audit result len=%d total=%d",len(found),total)}
	if found[0].ID!="audit-4" || found[1].ID!="audit-2"{
		t.Fatalf("audit order = %q then %q, want newest first",found[0].ID,found[1].ID)
	}

	page,filteredTotal,err:=db.SearchAuditEntries(ctx,AuditFilter{
		Decision:"allow",Limit:1,Offset:1,
	})
	if err!=nil{t.Fatalf("SearchAuditEntries(page) error = %v",err)}
	if filteredTotal!=2 || len(page)!=1 || page[0].ID!="audit-1"{
		t.Fatalf("second allow page = %+v total=%d",page,filteredTotal)
	}
}

func TestSearchAuditEntriesRejectsInvalidFiltersAndBoundsLimit(t *testing.T) {
	ctx:=context.Background()
	db,err:=Open(ctx,filepath.Join(t.TempDir(),"audit-invalid.db"))
	if err!=nil{t.Fatalf("Open() error = %v",err)}
	defer db.Close()
	if err:=db.Migrate(ctx);err!=nil{t.Fatalf("Migrate() error = %v",err)}

	if _,_,err:=db.SearchAuditEntries(ctx,AuditFilter{Principal:"admin OR 1=1"});err==nil{
		t.Fatal("unsafe principal filter was accepted")
	}
	if _,_,err:=db.SearchAuditEntries(ctx,AuditFilter{Decision:"anything"});err==nil{
		t.Fatal("invalid decision filter was accepted")
	}
	since:=time.Date(2027,1,2,0,0,0,0,time.UTC)
	until:=time.Date(2027,1,1,0,0,0,0,time.UTC)
	if _,_,err:=db.SearchAuditEntries(ctx,AuditFilter{Since:&since,Until:&until});err==nil{
		t.Fatal("inverted audit time range was accepted")
	}
	if _,_,err:=db.SearchAuditEntries(ctx,AuditFilter{Offset:-1});err==nil{
		t.Fatal("negative audit offset was accepted")
	}
}
